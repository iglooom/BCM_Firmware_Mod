#!/usr/bin/env python3
import unittest

from doubleclick_model import state6_command_for_oem


class DoubleClickTests(unittest.TestCase):
    def test_idle_first_rs_press_is_mapped_to_oem_state6_acceptance(self):
        self.assertEqual(state6_command_for_oem(8, 0), 1)

    def test_active_session_rs_press_is_not_remapped(self):
        self.assertEqual(state6_command_for_oem(8, 0x80), 8)

    def test_unrelated_commands_are_unchanged(self):
        for command in (0, 1, 2, 3, 7):
            self.assertEqual(state6_command_for_oem(command, 0), command)


if __name__ == "__main__":
    unittest.main()
