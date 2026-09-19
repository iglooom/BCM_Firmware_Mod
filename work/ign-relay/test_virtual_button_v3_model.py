#!/usr/bin/env python3
"""Tests for V3's measured two-pulse physical-button waveform."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("v3", HERE / "virtual_button_v3_common.py")
v3 = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(v3)


class V3WaveformTests(unittest.TestCase):
    def test_waveform_is_press_gap_press_release(self):
        s = v3.ModelState(mode_req=1)
        got = []
        for _ in range(v3.TOTAL_TICKS + 1):
            value, s = v3.button_tick(s, v3.MAGIC, 3)
            got.append(value)
        expected = ([2] * v3.PRESS_TICKS + [3] * v3.GAP_TICKS +
                    [2] * v3.PRESS_TICKS + [3])
        self.assertEqual(got, expected)
        self.assertEqual(s.expired, 1)
        self.assertEqual(s.sequence_tick, 0)

    def test_mode_zero_rearms_after_expiry(self):
        s = v3.ModelState(mode_req=1, expired=1)
        value, s = v3.button_tick(s, v3.MAGIC, 3)
        self.assertEqual(value, 3)
        s.mode_req = 0
        value, s = v3.button_tick(s, v3.MAGIC, 3)
        self.assertEqual((value, s.expired), (3, 0))
        s.mode_req = 1
        value, s = v3.button_tick(s, v3.MAGIC, 3)
        self.assertEqual(value, 2)

    def test_wrong_magic_is_oem_passthrough(self):
        s = v3.ModelState(mode_req=1)
        value, s = v3.button_tick(s, 0, 3)
        self.assertEqual(value, 3)
        self.assertEqual(s.hook_seen, 0)


if __name__ == "__main__": unittest.main(verbosity=2)
