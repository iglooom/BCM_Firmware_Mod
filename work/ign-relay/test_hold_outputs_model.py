#!/usr/bin/env python3
"""Behavioral tests for the ignition-off/output-hold cave protocol."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "hold_outputs_common", HERE / "hold_outputs_common.py")
common = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(common)


class HoldOutputsModelTests(unittest.TestCase):
    def test_wrong_magic_is_pure_pass_through(self):
        state = common.ModelState(mode_req=1, hook_seen=1)
        seen, state = common.latch_tick(state, 0, 0x81)
        effective, state = common.ignition_tick(state, 0, 7)
        self.assertEqual(seen, 0x81)
        self.assertEqual(effective, 7)
        self.assertEqual(state.hook_seen, 0)
        self.assertEqual(state.off_ticks, 0)

    def test_latch_hook_forces_only_ignition_and_fuel_bits(self):
        state = common.ModelState()
        value, state = common.latch_tick(state, common.MAGIC, 0x91)
        self.assertEqual(value, 0xD5)  # 0x91 | 0x44
        self.assertEqual(state.hook_seen, 1)

    def test_hold_only_never_changes_ignition(self):
        state = common.ModelState(mode_req=0)
        _, state = common.latch_tick(state, common.MAGIC, 0)
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 7)
        self.assertEqual(state.off_ticks, 0)
        self.assertEqual(state.off_expired, 0)

    def test_off_request_waits_until_latch_hook_has_run(self):
        state = common.ModelState(mode_req=1, hook_seen=0)
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 7)
        self.assertEqual(state.off_ticks, 0)

    def test_off_request_is_bounded_then_returns_to_oem(self):
        state = common.ModelState(mode_req=1)
        _, state = common.latch_tick(state, common.MAGIC, 0)
        for tick in range(1, common.OFF_TICK_LIMIT + 1):
            effective, state = common.ignition_tick(state, common.MAGIC, 7)
            self.assertEqual(effective, 1, "tick %d" % tick)
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 7)
        self.assertEqual(state.off_expired, 1)
        self.assertEqual(state.off_ticks, 0)

    def test_expiry_requires_mode_zero_before_reentry(self):
        state = common.ModelState(mode_req=1, hook_seen=1,
                                  off_expired=1, off_ticks=0)
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 7)
        state.mode_req = 0
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 7)
        self.assertEqual(state.off_expired, 0)
        state.mode_req = 1
        effective, state = common.ignition_tick(state, common.MAGIC, 7)
        self.assertEqual(effective, 1)
        self.assertEqual(state.off_ticks, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
