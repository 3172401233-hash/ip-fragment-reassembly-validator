"""fragment_reassembly 的 unittest 覆盖。

运行：python -m unittest
"""

import unittest

from fragment_reassembly import (
    FragmentEvent,
    ReassemblyStateMachine,
    TimeoutEvent,
)

SRC = "10.0.0.1"
DST = "192.0.2.1"
PROTO = 17


def frag(time, offset, mf, payload, ip_id=1, src=SRC, dst=DST, proto=PROTO,
         nat=None, mtu=None, origin=None):
    return FragmentEvent(
        time=time, src=src, dst=dst, ip_id=ip_id, protocol=proto,
        offset=offset, mf=mf, payload=payload, nat=nat,
        path_mtu=mtu, origin=origin,
    )


class TestBasicReassembly(unittest.TestCase):
    def test_in_order_success(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH"),
            frag(1.0, 8, False, b"IJKLMNOP"),
        ])
        self.assertEqual(len(report.attempts), 1)
        attempt = report.attempts[0]
        self.assertTrue(attempt.success)
        self.assertEqual(attempt.reason, "complete")
        self.assertEqual(attempt.payload, b"ABCDEFGHIJKLMNOP")
        self.assertFalse(attempt.wrong)
        self.assertEqual(report.conflicts, [])
        self.assertEqual(report.cleanups, [])

    def test_out_of_order_success(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 8, False, b"IJKLMNOP"),
            frag(1.0, 0, True, b"ABCDEFGH"),
        ])
        self.assertEqual(len(report.attempts), 1)
        self.assertTrue(report.attempts[0].success)
        self.assertEqual(report.attempts[0].payload, b"ABCDEFGHIJKLMNOP")

    def test_gap_never_completes_and_expires(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH"),
            frag(1.0, 24, False, b"YYYYYYYY"),  # 中间缺 8..24
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.attempts), 1)
        attempt = report.attempts[0]
        self.assertFalse(attempt.success)
        self.assertEqual(attempt.reason, "timeout_incomplete")
        self.assertIsNone(attempt.payload)


class TestNatPaths(unittest.TestCase):
    def test_same_nat_mapping_merges(self):
        nat = ("203.0.113.5", "198.51.100.9")
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH", nat=nat),
            frag(1.0, 8, False, b"IJKLMNOP", nat=nat),
        ])
        self.assertEqual(len(report.attempts), 1)
        self.assertTrue(report.attempts[0].success)
        self.assertEqual(report.attempts[0].key,
                         ("203.0.113.5", "198.51.100.9", 1, PROTO))

    def test_divergent_nat_splits_datagram(self):
        # 同一数据报的分片走不同路径，NAT 变换不一致 -> 落入两个队列。
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH", nat=("203.0.113.1", DST)),
            frag(1.0, 8, False, b"IJKLMNOP", nat=("203.0.113.2", DST)),
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.attempts), 2)
        self.assertTrue(all(not a.success for a in report.attempts))
        reasons = sorted(a.reason for a in report.attempts)
        self.assertEqual(reasons, ["missing_first_fragment", "timeout_incomplete"])
        self.assertEqual(len(report.cleanups), 2)


class TestOverlaps(unittest.TestCase):
    def test_conflicting_overlap_first_wins(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"AAAAAAAABBBBBBBB"),
            frag(1.0, 8, False, b"CCCCCCCC"),  # 重叠 [8,16) 字节不同
        ])
        self.assertEqual(len(report.conflicts), 1)
        conflict = report.conflicts[0]
        self.assertEqual(conflict.kind, "overlap")
        self.assertEqual((conflict.start, conflict.end), (8, 16))
        self.assertEqual(conflict.kept, b"BBBBBBBB")
        self.assertEqual(conflict.dropped, b"CCCCCCCC")
        attempt = report.attempts[0]
        self.assertTrue(attempt.success)
        self.assertEqual(attempt.payload, b"AAAAAAAABBBBBBBB")  # 先到者优先

    def test_identical_overlap_is_benign(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH"),
            frag(1.0, 0, True, b"ABCDEFGH"),  # 完全重复
            frag(2.0, 8, False, b"IJKLMNOP"),
        ])
        self.assertEqual(report.conflicts, [])
        self.assertTrue(report.attempts[0].success)
        self.assertEqual(report.attempts[0].payload, b"ABCDEFGHIJKLMNOP")

    def test_total_length_conflict(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH"),
            frag(1.0, 16, False, b"QQQQQQQQ"),  # total = 24
            frag(2.0, 16, False, b"RRRR"),      # 宣告 total = 20，冲突
            TimeoutEvent(time=100.0),
        ])
        kinds = [c.kind for c in report.conflicts]
        self.assertIn("total_length", kinds)


class TestMissingFirstFragment(unittest.TestCase):
    def test_missing_first_fragment_expires(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 8, False, b"IJKLMNOP"),  # 首片（offset 0）缺失
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.attempts), 1)
        attempt = report.attempts[0]
        self.assertFalse(attempt.success)
        self.assertEqual(attempt.reason, "missing_first_fragment")
        self.assertEqual(report.cleanups[0].reason, "missing_first_fragment")


class TestIdReuse(unittest.TestCase):
    def test_clean_id_reuse_new_generation(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"AAAAAAAA", origin="A"),
            frag(1.0, 8, False, b"AAAAAAAA", origin="A"),
            frag(2.0, 0, True, b"BBBBBBBB", origin="B"),  # 同键 ID 重用
            frag(3.0, 8, False, b"BBBBBBBB", origin="B"),
        ])
        self.assertEqual(len(report.attempts), 2)
        self.assertTrue(all(a.success for a in report.attempts))
        self.assertEqual([a.generation for a in report.attempts], [0, 1])
        self.assertEqual(report.attempts[0].payload, b"A" * 16)
        self.assertEqual(report.attempts[1].payload, b"B" * 16)
        self.assertEqual(report.wrong_reassemblies, [])

    def test_interleaved_id_reuse_yields_wrong_reassembly(self):
        # 两个数据报同键交替到达：重组“成功”但混装 -> 错误重组。
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"AAAAAAAA", origin="A"),
            frag(1.0, 8, False, b"BBBBBBBB", origin="B"),
        ])
        self.assertEqual(len(report.attempts), 1)
        attempt = report.attempts[0]
        self.assertTrue(attempt.success)
        self.assertTrue(attempt.wrong)
        self.assertEqual(attempt.origins, ("A", "B"))
        self.assertEqual(attempt.payload, b"AAAAAAAABBBBBBBB")
        self.assertEqual(report.wrong_reassemblies, [attempt])


class TestTimeoutCleanup(unittest.TestCase):
    def test_premature_cleanup_flagged(self):
        # 过早清理删除了仍可补齐的片段：后续分片到达时只能开新一代。
        sm = ReassemblyStateMachine(timeout=5.0)
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH", origin="A"),
            TimeoutEvent(time=10.0),                  # 清理 gen0
            frag(20.0, 8, False, b"IJKLMNOP", origin="A"),  # 本可补齐
            TimeoutEvent(time=200.0),
        ])
        self.assertEqual(len(report.cleanups), 2)
        self.assertTrue(report.cleanups[0].premature)
        self.assertFalse(report.cleanups[1].premature)
        self.assertTrue(all(not a.success for a in report.attempts))
        # 过期队列未被复活：晚到分片进入新一代。
        self.assertEqual([a.generation for a in report.attempts], [0, 1])

    def test_cleanup_order_by_last_update(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(3.0, 0, True, b"CCCCCCCC", ip_id=3),
            frag(1.0, 0, True, b"AAAAAAAA", ip_id=1),
            frag(2.0, 0, True, b"BBBBBBBB", ip_id=2),
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.cleanups), 3)
        ids = [c.key[2] for c in report.cleanups]
        self.assertEqual(ids, [1, 2, 3])  # 按 last_update 排序

    def test_timeout_event_override(self):
        sm = ReassemblyStateMachine(timeout=1000.0)  # 默认很长
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH"),
            TimeoutEvent(time=10.0, timeout=5.0),  # 事件级覆盖
        ])
        self.assertEqual(len(report.cleanups), 1)

    def test_recent_queue_survives_cleanup(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 0, True, b"AAAAAAAA", ip_id=1),
            frag(95.0, 0, True, b"BBBBBBBB", ip_id=2),
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.cleanups), 1)
        self.assertEqual(report.cleanups[0].key[2], 1)
        self.assertEqual(report.pending, [((SRC, DST, 2, PROTO), 0)])


class TestPathMtuChange(unittest.TestCase):
    def test_mtu_change_recorded_reassembly_continues(self):
        sm = ReassemblyStateMachine()
        report = sm.process([
            frag(0.0, 0, True, b"ABCDEFGH", mtu=1500),
            frag(1.0, 8, False, b"IJKLMNOP", mtu=1400),  # 路径 MTU 变化
        ])
        self.assertEqual(len(report.mtu_changes), 1)
        change = report.mtu_changes[0]
        self.assertEqual((change.old_mtu, change.new_mtu), (1500, 1400))
        self.assertTrue(report.attempts[0].success)
        self.assertEqual(report.attempts[0].payload, b"ABCDEFGHIJKLMNOP")


class TestValidation(unittest.TestCase):
    def test_unaligned_offset_dropped(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 3, True, b"ABCDEFGH"),  # offset 非 8 对齐
            frag(1.0, 0, True, b"ABCDEFGH"),
            frag(2.0, 8, False, b"IJKLMNOP"),
        ])
        self.assertEqual(len(report.invalid_fragments), 1)
        self.assertEqual(report.invalid_fragments[0].reason, "offset_not_aligned")
        self.assertTrue(report.attempts[0].success)

    def test_nonterminal_length_not_aligned_dropped(self):
        sm = ReassemblyStateMachine(timeout=10.0)
        report = sm.process([
            frag(0.0, 0, True, b"ABCDE"),  # MF=1 但长度非 8 的倍数
            TimeoutEvent(time=100.0),
        ])
        self.assertEqual(len(report.invalid_fragments), 1)
        self.assertEqual(report.invalid_fragments[0].reason,
                         "nonterminal_length_not_aligned")
        self.assertEqual(report.cleanups, [])  # 非法分片未入队

    def test_unknown_event_type_raises(self):
        sm = ReassemblyStateMachine()
        with self.assertRaises(TypeError):
            sm.process([object()])


class TestCrossNatStaleQueueScenario(unittest.TestCase):
    """端到端：跨 NAT 分片走不同路径 + 过早清理 + 过期队列不得复用。"""

    def test_full_scenario(self):
        sm = ReassemblyStateMachine(timeout=5.0)
        report = sm.process([
            # 数据报 A：两片经不同 NAT，键不一致。
            frag(0.0, 0, True, b"AAAAAAAA", nat=("198.51.100.1", DST),
                 origin="A"),
            frag(1.0, 8, False, b"aaaaaaaa", nat=("198.51.100.2", DST),
                 origin="A"),
            # 数据报 B：与 A 首片同键同 ID，但 NAT 后目的不同 -> 正常重组。
            frag(2.0, 0, True, b"BBBBBBBB", nat=("198.51.100.1", DST),
                 ip_id=2, origin="B"),
            frag(3.0, 8, False, b"bbbbbbbb", nat=("198.51.100.1", DST),
                 ip_id=2, origin="B"),
            TimeoutEvent(time=10.0),
            # A 的晚到分片：过期队列不得复活，且暴露过早清理。
            frag(20.0, 8, False, b"AAAAAAAA", nat=("198.51.100.1", DST),
                 origin="A"),
            TimeoutEvent(time=200.0),
        ])
        successes = [a for a in report.attempts if a.success]
        self.assertEqual(len(successes), 1)
        self.assertEqual(successes[0].payload, b"BBBBBBBBbbbbbbbb")
        self.assertFalse(successes[0].wrong)
        # 三次清理：A 的两个分裂队列 + 晚到分片的新一代。
        self.assertEqual(len(report.cleanups), 3)
        premature = [c for c in report.cleanups if c.premature]
        self.assertEqual(len(premature), 1)
        self.assertEqual(premature[0].key, ("198.51.100.1", DST, 1, PROTO))


if __name__ == "__main__":
    unittest.main()
