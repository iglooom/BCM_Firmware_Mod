#!/usr/bin/env python3
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("stage2_model", HERE / "stage2_model.py")
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load stage2 model")
MODEL = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(MODEL)
IgnitionOffPseudoRs = MODEL.IgnitionOffPseudoRs
PREHOLD_CONFIRM = MODEL.PREHOLD_CONFIRM
CONTACT_DURATION = MODEL.CONTACT_DURATION
CONTACT = MODEL.CONTACT
DOOR_OPEN = MODEL.DOOR_OPEN
DOOR_CLOSE = MODEL.DOOR_CLOSE
RFA_LOCK = MODEL.RFA_LOCK
RFA_RELEASE = MODEL.RFA_RELEASE
RFA_RELEASE_WAIT = MODEL.RFA_RELEASE_WAIT
PSEUDO_DARK = MODEL.PSEUDO_DARK
PSEUDO_HOLD = MODEL.PSEUDO_HOLD
PSEUDO_DARK_CYCLES = MODEL.PSEUDO_DARK_CYCLES
DOOR_OPEN_FRAMES = MODEL.DOOR_OPEN_FRAMES
DOOR_CLOSE_FRAMES = MODEL.DOOR_CLOSE_FRAMES
RFA_EVENT_TIMEOUT = MODEL.RFA_EVENT_TIMEOUT

VALID = dict(lock=True, key_outside=True, engine_running=True, ignition=6,
             pwpck=5, driver_door_locked=True)

NORMAL = {
    0x080: bytes.fromhex("7703063FD9060000"),
    0x295: bytes.fromhex("000064070F612412"),
    0x2A0: bytes.fromhex("06A000001E548076"),
    0x3A0: bytes.fromhex("4100000000000000"),
    0x415: bytes.fromhex("00C01A217C002C00"),
    0x1E0: bytes.fromhex("4280340080008000"),
    0x03A: bytes.fromhex("A283000080000000"),
}
DARK = {
    0x080: bytes.fromhex("7703013ED9010002"),
    0x295: NORMAL[0x295],
    0x2A0: NORMAL[0x2A0],
    0x3A0: bytes.fromhex("1100000000000000"),
    0x415: bytes.fromhex("00C01A217C008C00"),
    0x1E0: bytes.fromhex("4280000080008000"),
    0x03A: bytes.fromhex("A283000080000000"),
}
PSEUDO_RS = {
    # Exact steady state from mscan_remotestart_minimal.log: climate active,
    # courtesy/interior lights inactive.
    0x080: bytes.fromhex("7783003FD9000002"),
    0x295: NORMAL[0x295],
    0x2A0: NORMAL[0x2A0],
    0x3A0: bytes.fromhex("1100000000000000"),
    0x415: bytes.fromhex("00C01A217C008C00"),
    0x1E0: bytes.fromhex("4280000080008000"),
}


class PseudoRsTests(unittest.TestCase):
    def armed(self):
        state = IgnitionOffPseudoRs(); state.gate(**VALID); return state

    def advance_prehold(self, state, count=PREHOLD_CONFIRM):
        for _ in range(count):
            state.latch_hook(); state.pcm_hook(); state.controller_tick()

    def advance_to_rfa(self, state):
        self.advance_prehold(state)
        for _ in range(CONTACT_DURATION):
            self.assertTrue(state.controller_tick())
        original = tuple(NORMAL[0x080])
        for _ in range(DOOR_OPEN_FRAMES): state.output_080(*original)
        self.assertEqual(state.phase, DOOR_CLOSE)
        for _ in range(DOOR_CLOSE_FRAMES): state.output_080(*original)
        self.assertEqual(state.phase, RFA_LOCK)
        state.output_080(*original)

    def advance_to_pseudo(self, state, fob_id=2):
        self.advance_to_rfa(state)
        baseline = (0x02, 0x0F, 0, 0, fob_id, 0x02, 0, 0)
        injected, frame, events = state.rx_unpack_entry(baseline, rke_code=0)
        self.assertTrue(injected)
        self.assertEqual(frame[4], fob_id)
        self.assertEqual(frame[7], 0x41)
        self.assertEqual(events, (True, True, True, True, True))
        injected, frame, _ = state.rx_unpack_entry(baseline, rke_code=0x41)
        self.assertTrue(injected)
        self.assertEqual(frame[7], 0)
        state.rx_unpack_entry(baseline, rke_code=0)
        self.assertEqual(state.phase, PSEUDO_DARK)

    def test_valid_lock_arms_outputs_then_requests_ignition_off(self):
        state = self.armed()
        self.assertTrue(state.hold)
        self.assertFalse(state.controller_tick())
        self.advance_prehold(state)
        self.assertEqual(state.phase, CONTACT)
        values = [state.controller_tick() for _ in range(CONTACT_DURATION)]
        self.assertTrue(all(values))
        self.assertEqual(state.phase, DOOR_OPEN)

    def test_contact_requires_both_output_hooks_consecutively(self):
        state = self.armed()
        for _ in range(PREHOLD_CONFIRM + 3):
            state.latch_hook(); state.controller_tick()
        self.assertNotEqual(state.phase, CONTACT)
        self.advance_prehold(state, PREHOLD_CONFIRM - 1)
        self.assertNotEqual(state.phase, CONTACT)
        self.advance_prehold(state, 1)
        self.assertEqual(state.phase, CONTACT)

    def test_pd13_cycle_precedes_synthetic_lock_release(self):
        state = self.armed(); self.advance_to_rfa(state)
        contaminated = (0xF6, 0x0F, 0, 0, 0x7F, 0x02, 0xDF, 0xBE)
        injected, frame, events = state.rx_unpack_entry(contaminated, rke_code=0)
        self.assertTrue(injected)
        self.assertEqual(frame, (0xFA, 0x0F, 0, 1, 2, 2, 0xE0, 0x41))
        self.assertEqual(events, (True, True, True, True, True))
        injected, frame, _ = state.rx_unpack_entry(contaminated, rke_code=0x41)
        self.assertTrue(injected)
        self.assertEqual(frame[7], 0)
        state.rx_unpack_entry(contaminated, rke_code=0)
        self.assertEqual(state.phase, PSEUDO_DARK)

    def test_dynamic_trigger_fob_id_is_preserved(self):
        state = IgnitionOffPseudoRs(); state.gate(**{**VALID, "fob_id": 8})
        self.advance_to_rfa(state)
        injected, frame, _ = state.rx_unpack_entry((0,) * 8, rke_code=0)
        self.assertTrue(injected)
        self.assertEqual(frame[4], 8)

    def test_proven_dark_then_pseudo_rs_frame_recipe(self):
        state = self.armed(); self.advance_to_pseudo(state)
        for can_id, normal in NORMAL.items():
            self.assertEqual(state.output_ms(can_id, normal), DARK[can_id])
        # Tick only on 0x080. Existing proven sequencer switches on the fifth
        # 0x080 pass; four earlier cycles remain DARK.
        for _ in range(PSEUDO_DARK_CYCLES - 2):
            self.assertEqual(state.output_ms(0x080, NORMAL[0x080]), DARK[0x080])
        self.assertEqual(state.output_ms(0x080, NORMAL[0x080]), PSEUDO_RS[0x080])
        self.assertEqual(state.phase, PSEUDO_HOLD)
        for can_id, normal in NORMAL.items():
            expected = normal if can_id == 0x03A else PSEUDO_RS[can_id]
            self.assertEqual(state.output_ms(can_id, normal), expected)

    def test_pseudo_mode_has_no_time_based_release(self):
        state = self.armed(); self.advance_to_pseudo(state)
        for _ in range(20000):
            self.assertTrue(state.latch_hook())
            self.assertTrue(state.pcm_hook())
            state.gate(ignition=1)
        self.assertTrue(state.armed)
        self.assertTrue(state.hold)

    def test_unlock_and_driver_door_do_not_exit(self):
        state = self.armed(); self.advance_to_pseudo(state)
        state.gate(unlock=True, driver_door_locked=True, ignition=1)
        state.gate(unlock=True, driver_door_locked=False, ignition=1)
        self.assertTrue(state.armed)
        self.assertTrue(state.hold)

    def test_lockless_native_rs_patch_is_disabled_during_pseudo_mode(self):
        state = IgnitionOffPseudoRs()
        self.assertEqual(state.rs_state6_compare(8, session_latch=0), 1)
        self.assertEqual(state.rs_state6_compare(5, session_latch=0), 5)
        self.assertEqual(state.rs_state6_compare(8, session_latch=0x80), 8)
        state = self.armed(); self.advance_to_pseudo(state)
        self.assertEqual(state.rs_state6_compare(8, session_latch=0), 8)
        state.gate(remote_start=True, ignition=1)
        self.assertEqual(state.rs_state6_compare(8, session_latch=0), 8)
        state.rke_release()
        self.assertEqual(state.rs_state6_compare(8, session_latch=0), 1)

    def test_remote_start_button_exits_pseudo_mode(self):
        state = self.armed(); self.advance_to_pseudo(state)
        state.gate(remote_start=True, ignition=1)
        self.assertFalse(state.armed)
        self.assertFalse(state.hold)
        self.assertEqual(state.output_ms(0x080, NORMAL[0x080]), NORMAL[0x080])

    def test_bcm_ignition_on_exits_but_off_does_not(self):
        state = self.armed(); self.advance_to_pseudo(state)
        for ignition in (0, 1, 5): state.gate(ignition=ignition)
        self.assertTrue(state.armed)
        state.gate(ignition=6)
        self.assertFalse(state.armed)
        self.assertFalse(state.hold)

    def test_shutdown_suppression_tracks_output_hold(self):
        state = self.armed()
        self.assertEqual(state.output_150_d2(0x56), 0x56)
        self.advance_prehold(state)
        self.assertEqual(state.output_150_d2(0x56), 0x50)
        self.assertEqual(state.output_150_d2(0x76), 0x70)
        self.assertEqual(state.output_150_d2(0x55), 0x55)
        state.clear()
        self.assertEqual(state.output_150_d2(0x56), 0x56)

    def test_pwpck_commit_substitutes_only_running_value_in_pseudo_phase(self):
        state = self.armed()
        for value in range(16):
            self.assertEqual(state.pwpck_commit(value), value)
        self.advance_to_pseudo(state)
        for value in range(16):
            self.assertEqual(state.pwpck_commit(value), 8 if value == 5 else value)
        state.gate(ignition=6)
        self.assertEqual(state.pwpck_commit(5), 5)

    def test_interior_brightness_is_suppressed_on_can_not_at_relay(self):
        state = self.armed(); self.advance_to_pseudo(state)
        # Clear only 0x1E0 RheostatPositionCmd mask 0x3C; preserve neighbours.
        self.assertEqual(state.output_ms(0x1E0, bytes.fromhex("AAFF7F1122334455")),
                         bytes.fromhex("AAFF431122334455"))

    def test_minimal_recipe_preserves_unrelated_live_frames(self):
        state = self.armed(); self.advance_to_pseudo(state)
        live_295 = bytes.fromhex("A1B2C3D4E5F60718")
        live_2a0 = bytes.fromhex("1122334455667788")
        live_415 = bytes.fromhex("8877665544332211")
        self.assertEqual(state.output_ms(0x295, live_295), live_295)
        self.assertEqual(state.output_ms(0x2A0, live_2a0), live_2a0)
        # Only the PwPck high nibble is forced; torque/pedal neighbours stay live.
        self.assertEqual(state.output_ms(0x415, live_415),
                         bytes.fromhex("8877665544338211"))

    def test_pc13_diagnostic_mux_encodes_all_internal_boundaries(self):
        encode = IgnitionOffPseudoRs.pc13_diag_byte
        self.assertEqual(encode(0, d16=1, extracted=0, published=1,
                                requested=1, previous=0, sampled=1), 0x2D)
        self.assertEqual(encode(1, decoded=6, permissive=1,
                                inhibited=0, forced_low=1), 0x6E)
        self.assertEqual(encode(2, mismatch=30), 0x9E)
        self.assertEqual(encode(2, mismatch=255), 0xBF)
        self.assertEqual(encode(3, source_state=5, mismatch=30,
                                switch_command=1, hold_phase=1), 0xFD)

    def test_scl_permissive_diagnostic_serializes_every_input(self):
        values = list(range(13))
        raw = [0x47, 0x4F, 0x53, 0x42, 0x12, 0x34, 0x56, 0x78,
               0x9A, 0xBC, 0x01]
        expected = values + raw
        for slot, value in enumerate(expected):
            marker, sample = IgnitionOffPseudoRs.scl_diag_sample(
                slot, values, raw)
            self.assertEqual(marker, 0xC0 + slot)
            self.assertEqual(sample, value)
        self.assertEqual(IgnitionOffPseudoRs.scl_diag_sample(
            24, values, raw), (0xC0, 0))

    def test_scl_supervisory_diagnostic_serializes_24_boundaries(self):
        record = [(i * 7) & 0xFF for i in range(24)]
        for slot, value in enumerate(record):
            marker, sample = IgnitionOffPseudoRs.scl_supervisory_diag_sample(
                slot, record)
            self.assertEqual(marker, 0xC0 + slot)
            self.assertEqual(sample, value)
        self.assertEqual(IgnitionOffPseudoRs.scl_supervisory_diag_sample(
            24, record), (0xC0, 0))

    def test_scl_safety_diagnostic_serializes_16_boundaries(self):
        record = [(i * 11) & 0xFF for i in range(16)]
        for slot, value in enumerate(record):
            marker, sample = IgnitionOffPseudoRs.scl_safety_diag_sample(
                slot, record)
            self.assertEqual(marker, 0xC0 + slot)
            self.assertEqual(sample, value)
        self.assertEqual(IgnitionOffPseudoRs.scl_safety_diag_sample(
            16, record), (0xC0, 0))

    def test_scl_local_native_rs_view_starts_before_ignition_off(self):
        view = IgnitionOffPseudoRs.scl_native_rs_view
        self.assertEqual(view(0x12, phase=0), 0x12)
        self.assertEqual(view(0x12, phase=1), 0x12)
        self.assertEqual(view(0x12, phase=CONTACT), 0x92)
        self.assertEqual(view(0x92, phase=PSEUDO_HOLD), 0x92)

    def test_rfa_commit_timeout_fails_closed(self):
        state = self.armed(); state.phase = RFA_LOCK; state.rfa_count = 1
        for _ in range(RFA_EVENT_TIMEOUT + 1):
            state.rx_unpack_entry((0,) * 8, rke_code=0)
        self.assertFalse(state.armed)
        self.assertFalse(state.hold)

    def test_invalid_held_lock_requires_release_before_retry(self):
        state = IgnitionOffPseudoRs(); args = dict(VALID); args["key_outside"] = False
        state.gate(**args); state.gate(**VALID)
        self.assertFalse(state.armed)
        state.gate(lock=False); state.gate(**VALID)
        self.assertTrue(state.armed)


if __name__ == "__main__": unittest.main()
