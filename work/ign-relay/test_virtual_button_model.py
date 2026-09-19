#!/usr/bin/env python3
"""Behavioral tests for V2's bounded virtual Start/Stop-button pulse."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "virtual_button_common", HERE / "virtual_button_common.py")
common = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(common)


class VirtualButtonModelTests(unittest.TestCase):
    def test_wrong_magic_preserves_oem_button(self):
        state = common.ModelState(mode_req=1)
        value, state = common.button_tick(state, 0, 0)
        self.assertEqual(value, 0)
        self.assertEqual(state.hook_seen, 0)
        self.assertEqual(state.pulse_ticks, 0)

    def test_hold_only_proves_hook_seen_without_pressing_button(self):
        state = common.ModelState(mode_req=0)
        value, state = common.button_tick(state, common.MAGIC, 0)
        self.assertEqual(value, 0)
        self.assertEqual(state.hook_seen, 1)
        self.assertEqual(state.expired, 0)

    def test_command_emits_exact_bounded_press_then_releases(self):
        state = common.ModelState(mode_req=1)
        got = []
        for _ in range(common.BUTTON_PULSE_TICKS + 1):
            value, state = common.button_tick(state, common.MAGIC, 0)
            got.append(value)
        self.assertEqual(got[:-1], [common.BUTTON_PRESSED] * common.BUTTON_PULSE_TICKS)
        self.assertEqual(got[-1], 0)
        self.assertEqual(state.expired, 1)
        self.assertEqual(state.pulse_ticks, 0)

    def test_expired_command_cannot_repeat_until_mode_zero(self):
        state = common.ModelState(mode_req=1, hook_seen=1, expired=1)
        value, state = common.button_tick(state, common.MAGIC, 0)
        self.assertEqual(value, 0)
        state.mode_req = 0
        value, state = common.button_tick(state, common.MAGIC, 0)
        self.assertEqual(value, 0)
        self.assertEqual(state.expired, 0)
        state.mode_req = 1
        value, state = common.button_tick(state, common.MAGIC, 0)
        self.assertEqual(value, common.BUTTON_PRESSED)
        self.assertEqual(state.pulse_ticks, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
