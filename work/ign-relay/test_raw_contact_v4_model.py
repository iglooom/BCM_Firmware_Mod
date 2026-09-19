#!/usr/bin/env python3
"""Behavior tests for V4 raw Start/Stop contact injection."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("v4", HERE / "raw_contact_v4_common.py")
v4 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v4)


class RawContactV4Tests(unittest.TestCase):
    def test_exactly_bounded_high_contact_interval(self):
        state = v4.ModelState(mode_req=1, latch_hook_seen=1)
        values = []
        original = 0x8123
        for _ in range(v4.PRESS_TICKS + 1):
            value, state = v4.raw_input_tick(state, v4.MAGIC, original)
            values.append(value)
        self.assertEqual(values[:-1], [original | v4.CONTACT_MASK] * v4.PRESS_TICKS)
        self.assertEqual(values[-1], original)
        self.assertEqual(state.expired, 1)
        self.assertEqual(state.sequence_tick, 0)

    def test_refuses_contact_injection_until_output_hold_hook_is_ready(self):
        state = v4.ModelState(mode_req=1, latch_hook_seen=0)
        value, state = v4.raw_input_tick(state, v4.MAGIC, 0x0123)
        self.assertEqual(value, 0x0123)
        self.assertEqual(state.sequence_tick, 0)

    def test_mode_zero_rearms_after_expiry(self):
        state = v4.ModelState(mode_req=0, latch_hook_seen=1,
                              expired=1, sequence_tick=17)
        value, state = v4.raw_input_tick(state, v4.MAGIC, 0x1234)
        self.assertEqual(value, 0x1234)
        self.assertEqual((state.expired, state.sequence_tick), (0, 0))

    def test_wrong_magic_is_strict_passthrough(self):
        state = v4.ModelState(mode_req=1, latch_hook_seen=1, sequence_tick=4)
        value, state = v4.raw_input_tick(state, 0, 0xA55A)
        self.assertEqual(value, 0xA55A)
        self.assertEqual((state.hook_seen, state.sequence_tick), (0, 0))

    def test_forcing_preserves_every_non_contact_bit(self):
        for original in range(0x10000):
            state = v4.ModelState(mode_req=1, latch_hook_seen=1)
            value, _ = v4.raw_input_tick(state, v4.MAGIC, original)
            self.assertEqual((value ^ original) & ~v4.CONTACT_MASK, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
