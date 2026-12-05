"""IP 分片重组状态机。

面向跨 NAT、多路径、超时清理场景下的重组正确性离线分析：

- 输入为事件流：分片到达事件（源、目的、IP ID、offset、MF、协议、
  NAT 变换、路径 MTU、真值 origin）与超时清理事件。
- 每个重组队列是一个状态机：COLLECTING -> COMPLETE / EXPIRED。
- 输出每次重组的成败与有效负载、冲突片段、错误重组（ID 重用导致
  的不同数据报混装）以及清理顺序（含“过早清理”标记）。

本模块只做确定性分析，不构造、不发送任何真实报文。
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# 重组键：NAT 变换后的 (源地址, 目的地址, IP ID, 协议)。
QueueKey = Tuple[str, str, int, int]


class QueueState(enum.Enum):
    COLLECTING = "collecting"
    COMPLETE = "complete"
    EXPIRED = "expired"


@dataclass
class FragmentEvent:
    """一个分片到达事件。offset 单位为字节（原始数据报字节空间）。"""

    time: float
    src: str
    dst: str
    ip_id: int
    protocol: int
    offset: int
    mf: bool
    payload: bytes
    nat: Optional[Tuple[str, str]] = None  # NAT 变换后的 (src, dst)
    path_mtu: Optional[int] = None
    origin: Optional[str] = None  # 真值标记：所属原始数据报，仅用于检测混装


@dataclass
class TimeoutEvent:
    """超时清理事件。timeout 为 None 时使用状态机默认超时。"""

    time: float
    timeout: Optional[float] = None


@dataclass
class ConflictRecord:
    key: QueueKey
    generation: int
    time: float
    kind: str  # "overlap" | "total_length"
    start: int
    end: int
    kept: bytes
    dropped: bytes
    kept_origin: Optional[str]
    dropped_origin: Optional[str]


@dataclass
class ReassemblyAttempt:
    key: QueueKey
    generation: int
    success: bool
    payload: Optional[bytes]
    reason: str  # "complete" | "missing_first_fragment" | "timeout_incomplete"
    time: float
    origins: Tuple[str, ...]
    wrong: bool  # 混装了多个原始数据报的分片（ID 重用腐蚀）


@dataclass
class CleanupRecord:
    key: QueueKey
    generation: int
    time: float
    reason: str
    premature: bool  # 清理后仍有同数据报分片到达，本可补齐
    fragments_held: int
    buffered_bytes: int
    origins: Tuple[str, ...]


@dataclass
class MtuChangeRecord:
    key: QueueKey
    generation: int
    time: float
    old_mtu: int
    new_mtu: int


@dataclass
class InvalidFragmentRecord:
    time: float
    key: QueueKey
    reason: str


@dataclass
class ReassemblyReport:
    attempts: List[ReassemblyAttempt] = field(default_factory=list)
    conflicts: List[ConflictRecord] = field(default_factory=list)
    cleanups: List[CleanupRecord] = field(default_factory=list)
    mtu_changes: List[MtuChangeRecord] = field(default_factory=list)
    invalid_fragments: List[InvalidFragmentRecord] = field(default_factory=list)
    wrong_reassemblies: List[ReassemblyAttempt] = field(default_factory=list)
    pending: List[Tuple[QueueKey, int]] = field(default_factory=list)


@dataclass
class _QueuedFragment:
    start: int
    end: int
    payload: bytes
    seq: int
    origin: Optional[str]


class _Queue:
    """单个重组队列（一个数据报一代）。"""

    def __init__(self, key: QueueKey, generation: int, created: float):
        self.key = key
        self.generation = generation
        self.created = created
        self.last_update = created
        self.state = QueueState.COLLECTING
        self.fragments: List[_QueuedFragment] = []
        self.first_seen = False
        self.last_seen = False
        self.total_len: Optional[int] = None
        self.mtu: Optional[int] = None
        self.origins: List[str] = []

    def buffered_bytes(self) -> int:
        return sum(f.end - f.start for f in self.fragments)

    def coverage_complete(self) -> bool:
        if not self.first_seen or not self.last_seen or self.total_len is None:
            return False
        covered = 0
        for start, end in sorted((f.start, f.end) for f in self.fragments):
            if start > covered:
                return False
            covered = max(covered, end)
            if covered >= self.total_len:
                return True
        return covered >= self.total_len

    def assemble(self) -> bytes:
        """先到者优先（first-received-wins）拼装有效负载。"""
        assert self.total_len is not None
        buf = bytearray(self.total_len)
        covered = bytearray(self.total_len)
        for frag in self.fragments:  # 按到达顺序
            for pos in range(frag.start, min(frag.end, self.total_len)):
                if not covered[pos]:
                    buf[pos] = frag.payload[pos - frag.start]
                    covered[pos] = 1
        return bytes(buf)


class ReassemblyStateMachine:
    """分片重组状态机。process() 消费事件流并产出 ReassemblyReport。"""

    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout
        self._queues: Dict[QueueKey, List[_Queue]] = {}

    # -- 公开入口 ------------------------------------------------------

    def process(self, events) -> ReassemblyReport:
        report = ReassemblyReport()
        for event in events:
            if not isinstance(event, (FragmentEvent, TimeoutEvent)):
                raise TypeError("未知事件类型: %r" % (event,))
        ordered = sorted(enumerate(events), key=lambda p: (p[1].time, p[0]))
        keyed_fragments: List[Tuple[FragmentEvent, QueueKey]] = []
        for seq, (_, event) in enumerate(ordered):
            if isinstance(event, FragmentEvent):
                key = self._key_of(event)
                keyed_fragments.append((event, key))
                self._on_fragment(event, key, seq, report)
            else:
                self._on_timeout(event, report)
        for key, generations in self._queues.items():
            for queue in generations:
                if queue.state is QueueState.COLLECTING:
                    report.pending.append((key, queue.generation))
        self._mark_premature(report, keyed_fragments)
        return report

    # -- 内部逻辑 ------------------------------------------------------

    @staticmethod
    def _key_of(event: FragmentEvent) -> QueueKey:
        src, dst = event.nat if event.nat is not None else (event.src, event.dst)
        return (src, dst, event.ip_id, event.protocol)

    def _latest_collecting(self, key: QueueKey) -> Optional[_Queue]:
        generations = self._queues.get(key)
        if generations and generations[-1].state is QueueState.COLLECTING:
            return generations[-1]
        return None

    def _new_generation(self, key: QueueKey, time: float) -> _Queue:
        generations = self._queues.setdefault(key, [])
        queue = _Queue(key, len(generations), time)
        generations.append(queue)
        return queue

    def _validate(self, event: FragmentEvent, queue: Optional[_Queue]) -> Optional[str]:
        if event.offset % 8 != 0:
            return "offset_not_aligned"
        if event.mf and len(event.payload) % 8 != 0:
            return "nonterminal_length_not_aligned"
        if event.mf and not event.payload:
            return "empty_nonterminal"
        if queue is not None and queue.total_len is not None \
                and event.offset >= queue.total_len:
            return "beyond_total_length"
        return None

    def _on_fragment(
        self, event: FragmentEvent, key: QueueKey, seq: int, report: ReassemblyReport
    ) -> None:
        queue = self._latest_collecting(key)
        invalid = self._validate(event, queue)
        if invalid is not None:
            report.invalid_fragments.append(
                InvalidFragmentRecord(time=event.time, key=key, reason=invalid)
            )
            return
        if queue is None:
            # 首片、ID 重用（上一代已 COMPLETE）或过期后晚到分片：开新一代，
            # 绝不复用 EXPIRED 队列。
            queue = self._new_generation(key, event.time)
        queue.last_update = event.time

        if event.path_mtu is not None:
            if queue.mtu is None:
                queue.mtu = event.path_mtu
            elif queue.mtu != event.path_mtu:
                report.mtu_changes.append(
                    MtuChangeRecord(
                        key=key,
                        generation=queue.generation,
                        time=event.time,
                        old_mtu=queue.mtu,
                        new_mtu=event.path_mtu,
                    )
                )
                queue.mtu = event.path_mtu

        start = event.offset
        end = start + len(event.payload)

        # 重叠检测：与已排队分片逐段比较，字节不一致记为冲突（先到者优先）。
        for held in queue.fragments:
            lo, hi = max(held.start, start), min(held.end, end)
            if lo < hi:
                old = held.payload[lo - held.start : hi - held.start]
                new = event.payload[lo - start : hi - start]
                if old != new:
                    report.conflicts.append(
                        ConflictRecord(
                            key=key,
                            generation=queue.generation,
                            time=event.time,
                            kind="overlap",
                            start=lo,
                            end=hi,
                            kept=old,
                            dropped=new,
                            kept_origin=held.origin,
                            dropped_origin=event.origin,
                        )
                    )

        if not event.mf:
            if queue.total_len is not None and queue.total_len != end:
                report.conflicts.append(
                    ConflictRecord(
                        key=key,
                        generation=queue.generation,
                        time=event.time,
                        kind="total_length",
                        start=0,
                        end=end,
                        kept=b"",
                        dropped=b"",
                        kept_origin=queue.fragments[-1].origin
                        if queue.fragments
                        else None,
                        dropped_origin=event.origin,
                    )
                )
            else:
                queue.total_len = end
            queue.last_seen = True
        if start == 0:
            queue.first_seen = True

        queue.fragments.append(
            _QueuedFragment(start=start, end=end, payload=event.payload,
                            seq=seq, origin=event.origin)
        )
        if event.origin is not None and event.origin not in queue.origins:
            queue.origins.append(event.origin)

        if queue.coverage_complete():
            queue.state = QueueState.COMPLETE
            payload = queue.assemble()
            origins = tuple(queue.origins)
            wrong = len(origins) > 1
            attempt = ReassemblyAttempt(
                key=key,
                generation=queue.generation,
                success=True,
                payload=payload,
                reason="complete",
                time=event.time,
                origins=origins,
                wrong=wrong,
            )
            report.attempts.append(attempt)
            if wrong:
                report.wrong_reassemblies.append(attempt)

    def _on_timeout(self, event: TimeoutEvent, report: ReassemblyReport) -> None:
        timeout = event.timeout if event.timeout is not None else self.timeout
        deadline = event.time - timeout
        expiring = [
            queue
            for generations in self._queues.values()
            for queue in generations
            if queue.state is QueueState.COLLECTING and queue.last_update <= deadline
        ]
        # 确定性清理顺序：按最后更新时间，再按重组键。
        expiring.sort(key=lambda q: (q.last_update, q.key))
        for queue in expiring:
            queue.state = QueueState.EXPIRED
            reason = (
                "missing_first_fragment"
                if not queue.first_seen
                else "timeout_incomplete"
            )
            report.cleanups.append(
                CleanupRecord(
                    key=queue.key,
                    generation=queue.generation,
                    time=event.time,
                    reason=reason,
                    premature=False,
                    fragments_held=len(queue.fragments),
                    buffered_bytes=queue.buffered_bytes(),
                    origins=tuple(queue.origins),
                )
            )
            report.attempts.append(
                ReassemblyAttempt(
                    key=queue.key,
                    generation=queue.generation,
                    success=False,
                    payload=None,
                    reason=reason,
                    time=event.time,
                    origins=tuple(queue.origins),
                    wrong=False,
                )
            )

    @staticmethod
    def _mark_premature(
        report: ReassemblyReport, keyed_fragments: List[Tuple[FragmentEvent, QueueKey]]
    ) -> None:
        """清理后仍有同数据报分片到达 -> 该清理为过早清理。

        无 origin 真值时无法区分同 ID 的不同数据报，保守标记为过早。
        """
        for cleanup in report.cleanups:
            for event, key in keyed_fragments:
                if event.time <= cleanup.time or key != cleanup.key:
                    continue
                if event.origin is None or event.origin in cleanup.origins:
                    cleanup.premature = True
                    break
