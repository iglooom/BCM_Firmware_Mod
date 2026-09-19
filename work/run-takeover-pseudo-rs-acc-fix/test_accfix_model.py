#!/usr/bin/env python3
"""Behavioral regression tests for the ACC-FIX half of the combined build."""
import unittest


def apply_accfix(d1, d5, d6, pcm_0c0_d0, stored_speed, latch):
    """Model the exact edge-latched transformation emitted by both TX caves."""
    if d1 & 0x40:
        if latch == 0:
            latch = 1 if (pcm_0c0_d0 & 0x48) and stored_speed != 0 else 2
        d5 |= 0x20 if latch == 1 else 0x80
        d1 &= 0xBF
    else:
        latch = 0

    if d1 & 0x20:
        d6 = (d6 & 0x9F) | 0x40
        d1 &= 0xDF
    return d1, d5, d6, latch


class AccFixModelTests(unittest.TestCase):
    def test_idle_is_unchanged(self):
        self.assertEqual(apply_accfix(0x00, 0x12, 0x93, 0x00, 0, 0),
                         (0x00, 0x12, 0x93, 0))

    def test_res_plus_without_resume_evidence_becomes_set_plus(self):
        d1, d5, d6, latch = apply_accfix(0x40, 0x00, 0xB3, 0x00, 0, 0)
        self.assertEqual((d1, d5, d6, latch), (0x00, 0x80, 0xB3, 2))

    def test_cancelled_with_stored_speed_becomes_resume(self):
        d1, d5, d6, latch = apply_accfix(0x40, 0x00, 0xB3, 0x40, 30, 0)
        self.assertEqual((d1, d5, d6, latch), (0x00, 0x20, 0xB3, 1))

    def test_decayed_cancel_state_with_stored_speed_is_resume(self):
        d1, d5, _d6, latch = apply_accfix(0x40, 0x00, 0xB3, 0x18, 30, 0)
        self.assertEqual((d1, d5, latch), (0x00, 0x20, 1))

    def test_limiter_cancelled_with_stored_speed_becomes_resume(self):
        d1, d5, _d6, latch = apply_accfix(0x40, 0x00, 0xB3, 0x48, 30, 0)
        self.assertEqual((d1, d5, latch), (0x00, 0x20, 1))

    def test_held_resume_does_not_flip_to_set_plus_mid_press(self):
        latch = 0
        outputs = []
        for status, speed in [(0x38, 0x50)] * 3 + [(0x30, 0x55)] * 4:
            _d1, d5, _d6, latch = apply_accfix(
                0x40, 0x00, 0xB3, status, speed, latch)
            outputs.append(d5)
        self.assertEqual(outputs, [0x20] * 7)
        self.assertEqual(latch, 1)

    def test_release_clears_latch_and_next_press_is_redecided(self):
        _d1, _d5, _d6, latch = apply_accfix(0x40, 0, 0, 0x40, 30, 0)
        self.assertEqual(latch, 1)
        _d1, _d5, _d6, latch = apply_accfix(0x00, 0, 0, 0x00, 0, latch)
        self.assertEqual(latch, 0)
        _d1, d5, _d6, latch = apply_accfix(0x40, 0, 0, 0x00, 0, latch)
        self.assertEqual((d5, latch), (0x80, 2))

    def test_limiter_maps_to_10_and_preserves_neighbour_bits(self):
        d1, d5, d6, latch = apply_accfix(0x20, 0x11, 0xB3, 0, 0, 0)
        self.assertEqual((d1, d5, d6, latch), (0x00, 0x11, 0xD3, 0))

    def test_combined_res_plus_and_limiter_remaps_both(self):
        d1, d5, d6, latch = apply_accfix(0x60, 0, 0xB3, 0x40, 30, 0)
        self.assertEqual((d1, d5, d6, latch), (0x00, 0x20, 0xD3, 1))


if __name__ == "__main__":
    unittest.main()
