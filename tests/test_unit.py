#!/usr/bin/env python3
"""Cases the packet file can't express. Run: python3 tests/test_unit.py"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cast_mdns_fix as c  # noqa: E402
from make_packets import UUID, known_answer, response  # noqa: E402
from dnslib import DNSRecord  # noqa: E402

NAME = f"Google-Cast-Group-{UUID}"


class Test(unittest.TestCase):
    def setUp(self):
        c._quiet = True
        self.now = 10_000.0
        patcher = mock.patch.object(c.time, "monotonic", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.state, self.limits = c.GroupState(), {}

    def handle(self, rec, mode="rewrite"):
        payload = rec if isinstance(rec, bytes) else bytes(rec.pack())
        return c.handle(payload, "02:00:00:00:00:01", "192.0.2.11", "224.0.0.251", 5353,
                        self.state, self.limits, mode)

    def test_goodbye_counts_again_when_the_other_name_is_long_gone(self):
        self.handle(response(NAME, 1, 32000))
        self.handle(response(NAME + "-1", 2, 32000))
        bye = response(NAME + "-1", 2, 32000, ttl=0)
        self.assertIsNone(self.handle(bye))
        self.now += c.LIVE_WINDOW + 1
        self.assertEqual(self.handle(bye), bytes(response(NAME, 2, 32000, ttl=0).pack()))

    def test_goodbye_is_held_while_another_speaker_has_the_name(self):
        def says(mac, name, ttl=120):
            payload = bytes(response(name, 1, 32000, ttl=ttl).pack())
            out = c.handle(payload, mac, "192.0.2.1", "224.0.0.251", 5353, self.state, self.limits, "rewrite")
            return c.group_names(DNSRecord.parse(out or payload))
        says("a", NAME), says("b", NAME), says("c", NAME + "-1")
        self.assertEqual(says("a", NAME, 0), {NAME + "-0"})
        self.assertEqual(says("c", NAME + "-1", 0), {NAME + "-1"})
        self.assertEqual(says("b", NAME, 0), {NAME})            # the last one: gone

    def test_a_corrupt_packet_is_not_repaired(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "packets.jsonl")) as f:
            packets = [json.loads(line) for line in f]
        tried = 0
        for p in packets:
            ip = bytearray.fromhex(p["ip"])
            if c.process_ip(bytes(ip), "m", c.GroupState(), {}, "rewrite"):
                tried += 1
                ip[-1] ^= 0xFF
                self.assertIsNone(c.process_ip(bytes(ip), "m", c.GroupState(), {}, "rewrite"))
        self.assertGreater(tried, 20)

    def test_changed_questions_or_flags_are_noticed(self):
        good = known_answer(NAME)
        payload = bytes(known_answer(NAME + "-1").pack())
        self.assertIsNone(c.verify(payload, bytes(good.pack())))
        good.header.tc = 1
        self.assertEqual(c.verify(payload, bytes(good.pack())), "header differs")
        good = known_answer(NAME)
        good.questions[0].qtype = 16
        self.assertEqual(c.verify(payload, bytes(good.pack())), "questions differ")

    def test_a_new_form_of_the_name_is_reported(self):
        with mock.patch.object(c, "log") as log:
            self.assertIsNone(self.handle(response("Google-Cast-Group-01234567-89ab", 1, 32000)))
            self.handle(response(NAME, 1, 32000))
        self.assertEqual([call.args[0] for call in log.call_args_list], ["unknown_name", "name_seen"])

    def test_only_cast_names_are_changed(self):
        payload = bytes(response(NAME + "-1", 1, 32000).pack()).replace(b"_googlecast", b"_otherthing")
        self.assertIsNone(self.handle(payload))

    def test_budget(self):
        budget = c.Budget()
        self.assertTrue(budget.left(10.1))
        budget.used += c.BUDGET
        self.assertFalse(budget.left(10.9))
        self.assertTrue(budget.left(11.0))

    def test_a_bad_rewrite_is_not_delivered(self):
        good = bytes(response(NAME, 2, 32000).pack())
        self.assertEqual(self.handle(response(NAME + "-1", 2, 32000)), good)
        for bad in (good[:-3], good.replace(b"Kitchen", b"Bedroom"), good.replace(b"-Group-0", b"-Group-9")):
            payload = bytes(response(NAME + "-1", 2, 32000).pack())
            with mock.patch.object(DNSRecord, "pack", lambda self: bad):
                self.assertIsNone(self.handle(payload))
            for check in (c.verify, c.zc_verify):       # each one on its own
                try:
                    problem = check(payload, bad)
                except Exception:                       # noqa: BLE001  not even parseable
                    continue
                self.assertTrue(problem)

    def test_nothing_is_delivered_in_the_other_modes(self):
        for mode in ("log", "passthrough"):
            self.assertIsNone(self.handle(response(NAME + "-1", 2, 32000), mode))

    def test_oversized_packets_are_not_parsed(self):
        with mock.patch.object(DNSRecord, "parse") as parse:
            self.assertIsNone(self.handle(b"\0" * 12 + c.MARKER + b"x" * c.MAX_PAYLOAD))
            self.assertIsNone(self.handle(b"\0" * 6 + b"\xff\xff" + b"\0" * 4 + c.MARKER))
        parse.assert_not_called()

    def test_memory_and_logs_are_bounded(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(c, "LOG_BYTES", 10_000), \
                mock.patch.object(c, "_log_file", c.CappedFile(os.path.join(tmp, "events.log"))):
            for i in range(1500):
                self.now += 1
                self.handle(response(f"Google-Cast-Group-{i % 100:032x}-{i}", 1, 32000))
            for i in range(50):
                self.handle(response(f"{NAME}-{i}", 1, 32000))
            size = sum(os.path.getsize(os.path.join(tmp, f)) for f in os.listdir(tmp))
        self.assertLess(size, 25_000)
        self.assertLessEqual(len(self.state.groups), c.MAX_GROUPS)
        self.assertLessEqual(max(map(len, self.state.groups.values())), c.MAX_ENTRIES)
        self.assertLessEqual(len(self.limits), c.MAX_LIMITS)

    def test_a_full_disk_does_not_matter(self):
        with mock.patch.object(c, "_log_file", c.CappedFile("/dev/full")):
            self.assertIsNotNone(self.handle(response(NAME + "-1", 2, 32000)))


if __name__ == "__main__":
    unittest.main()
