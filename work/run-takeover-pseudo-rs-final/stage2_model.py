"""Behavior model for LOCK-to-pseudo-RS retained-run firmware."""
from dataclasses import dataclass

PREHOLD_CONFIRM = 20
CONTACT_DURATION = 60
PREHOLD = 1
CONTACT = 2
DOOR_OPEN = 4
DOOR_CLOSE = 5
RFA_LOCK = 6
RFA_RELEASE = 7
RFA_RELEASE_WAIT = 8
PSEUDO_DARK = 9
PSEUDO_HOLD = 10
DOOR_OPEN_FRAMES = 4
DOOR_CLOSE_FRAMES = 5
RFA_EVENT_TIMEOUT = 200
PSEUDO_DARK_CYCLES = 5

DARK_EDITS = {
    0x080: {1: 0x03, 2: 0x01, 3: 0x3E, 4: 0xD9, 5: 0x01, 7: 0x02},
    0x3A0: {0: 0x11},
}
PSEUDO_RS_EDITS = {
    # Exact climate-working steady state captured in
    # mscan_remotestart_minimal.log. Other full frames remain OEM/live.
    0x080: {1: 0x83, 2: 0x00, 3: 0x3F, 4: 0xD9, 5: 0x00, 7: 0x02},
    0x3A0: {0: 0x11},
}
MASKED_EDITS = {
    # 0x415 PwPck high nibble: 5 -> 8, preserve packed neighbour bits.
    0x415: {6: (0xF0, 0x80)},
    # 0x1E0 RheostatPositionCmd: suppress transmitted interior brightness.
    0x1E0: {2: (0x3C, 0x00)},
}


@dataclass
class IgnitionOffPseudoRs:
    armed: bool = False
    hold: bool = False
    press_latched: bool = False
    phase: int = 0
    latch_seen: bool = False
    pcm_seen: bool = False
    confirm: int = 0
    contact_ticks: int = 0
    rfa_count: int = 0
    pseudo_count: int = 0
    trigger_fob_id: int = 0
    rs_guard_announces: tuple = (False, False)
    rs_exit_inhibit: bool = False

    def gate(self, *, lock=False, unlock=False, remote_start=False,
             key_outside=False, engine_running=False, ignition=0, pwpck=0,
             driver_door_locked=False, fob_id=2):
        # Once pseudo-RS begins, only the RS button or genuine BCM ignition-On
        # ends retained run. Door unlock/open is deliberately ignored.
        if self.armed and self.phase >= PSEUDO_DARK:
            if remote_start:
                self.rs_exit_inhibit = True
                self.clear(preserve_rs_inhibit=True)
                return
            if ignition >= 6:
                self.clear()
                return

        if not lock:
            self.press_latched = False
            return
        if self.press_latched:
            return
        self.press_latched = True
        if self.armed:
            return
        if not (key_outside and engine_running and ignition >= 6 and pwpck == 5):
            return
        self.armed = self.hold = True
        self.phase = PREHOLD
        self.latch_seen = self.pcm_seen = False
        self.confirm = self.contact_ticks = self.rfa_count = self.pseudo_count = 0
        self.rs_guard_announces = (False, False)
        self.trigger_fob_id = fob_id

    def latch_hook(self):
        if not (self.armed and self.hold):
            return False
        self.latch_seen = True
        return True

    def pcm_hook(self):
        if not (self.armed and self.hold):
            return False
        self.pcm_seen = True
        return True

    def controller_tick(self, *, key_outside=True, engine_running=True,
                        ignition=6, pwpck=5, unlock=False, remote_start=False,
                        raw_contacts=0, debounced_contacts=0):
        if not self.armed:
            return False
        if self.phase == PREHOLD:
            if not (key_outside and engine_running and ignition >= 6 and pwpck == 5):
                self.clear()
                return False
            if raw_contacts & 0x6000 or debounced_contacts & 0xC0:
                self.latch_seen = self.pcm_seen = False
                self.confirm = 0
                return False
            if not (self.latch_seen and self.pcm_seen):
                self.latch_seen = self.pcm_seen = False
                self.confirm = 0
                return False
            self.latch_seen = self.pcm_seen = False
            self.confirm += 1
            if self.confirm >= PREHOLD_CONFIRM:
                self.confirm = self.contact_ticks = 0
                self.phase = CONTACT
            return False
        if self.phase == CONTACT:
            if remote_start:
                self.clear()
                return False
            if not key_outside or raw_contacts & 0x6000:
                self.clear()
                return False
            self.contact_ticks += 1
            if self.contact_ticks >= CONTACT_DURATION:
                self.rfa_count = 0
                self.phase = DOOR_OPEN
            return True
        return False

    def pd13_input(self, sampled_switch_byte):
        if self.armed and self.phase == DOOR_OPEN:
            return sampled_switch_byte ^ 0x20
        return sampled_switch_byte

    def output_080(self, *payload):
        frame = tuple(payload)
        if self.armed and self.phase == DOOR_OPEN:
            self.rfa_count += 1
            if self.rfa_count >= DOOR_OPEN_FRAMES:
                self.rfa_count = 0
                self.phase = DOOR_CLOSE
        elif self.armed and self.phase == DOOR_CLOSE:
            self.rfa_count += 1
            if self.rfa_count >= DOOR_CLOSE_FRAMES:
                self.rfa_count = 0
                self.phase = RFA_LOCK
        elif self.armed and self.phase == RFA_LOCK and self.rfa_count == 0:
            self.rfa_count = 1
        return frame

    def rx_unpack_entry(self, frame, *, rke_code=0, **_unused):
        data = list(frame)
        no_events = (False, False, False, False, False)
        if not self.armed:
            return False, tuple(data), no_events

        def publish(command):
            data[0] = data[0] & 0xF1 | 0x0A
            data[3] |= 0x01
            data[4] = self.trigger_fob_id
            data[6] = data[6] & 0xC0 | 0x20
            data[7] = command
            self.rs_guard_announces = (True, True)
            return True, tuple(data), (True, True, True, True, True)

        def bounded_wait():
            self.rfa_count += 1
            if self.rfa_count >= RFA_EVENT_TIMEOUT:
                self.clear()
                return False
            return True

        if self.phase == RFA_LOCK:
            if self.rfa_count == 0:
                return False, tuple(data), no_events
            self.rfa_count = 0
            self.phase = RFA_RELEASE
            return publish(0x41)
        if self.phase == RFA_RELEASE:
            if not bounded_wait():
                return False, tuple(data), no_events
            if rke_code != 0x41:
                return False, tuple(data), no_events
            self.rfa_count = 0
            self.phase = RFA_RELEASE_WAIT
            return publish(0)
        if self.phase == RFA_RELEASE_WAIT:
            if not bounded_wait():
                return False, tuple(data), no_events
            if rke_code != 0:
                return False, tuple(data), no_events
            self.rfa_count = self.pseudo_count = 0
            self.phase = PSEUDO_DARK
        return False, tuple(data), no_events

    def output_ms(self, can_id, payload):
        data = bytearray(payload)
        if not self.armed or self.phase < PSEUDO_DARK:
            return bytes(data)
        if can_id == 0x080 and self.phase == PSEUDO_DARK:
            self.pseudo_count += 1
            if self.pseudo_count >= PSEUDO_DARK_CYCLES:
                self.phase = PSEUDO_HOLD
        edits = DARK_EDITS if self.phase == PSEUDO_DARK else PSEUDO_RS_EDITS
        for offset, value in edits.get(can_id, {}).items():
            data[offset] = value
        for offset, (mask, value) in MASKED_EDITS.get(can_id, {}).items():
            data[offset] = data[offset] & ~mask | value
        return bytes(data)

    def rs_state6_compare(self, command, session_latch=0):
        """Allow lockless native RS only outside pseudo mode and native sessions."""
        if (command == 8 and not self.armed and not self.rs_exit_inhibit and
                not session_latch & 0x80):
            return 1
        return command

    def rke_release(self):
        self.rs_exit_inhibit = False

    def output_150_d2(self, value):
        if self.armed and self.phase >= CONTACT and value & 0x07 == 6:
            return value & 0xF8
        return value

    @staticmethod
    def scl_native_rs_view(genuine_value, phase):
        """Present native-RS request to SCL before pseudo forces ignition Off."""
        return genuine_value | (0x80 if phase >= CONTACT else 0)

    @staticmethod
    def scl_safety_diag_sample(slot, record):
        """Serialize one of 16 SCL secondary-safety boundary bytes."""
        slot %= 16
        return 0xC0 + slot, record[slot] & 0xFF

    @staticmethod
    def scl_supervisory_diag_sample(slot, record):
        """Serialize one of 24 SCL supervisory boundary bytes."""
        slot %= 24
        return 0xC0 + slot, record[slot] & 0xFF

    @staticmethod
    def scl_diag_sample(slot, intermediates, raw_sources):
        """Serialize the 24-slot SCL permissive diagnostic record."""
        slot %= 24
        record = list(intermediates[:13]) + list(raw_sources[:11])
        return 0xC0 + slot, record[slot] & 0xFF

    @staticmethod
    def pc13_diag_byte(slot, **state):
        """Encode one tagged PC13 diagnostic sample for MS 0x295 d4."""
        tag = slot & 3
        if tag == 0:
            return ((state.get("d16", 0) & 1) |
                    (state.get("extracted", 0) & 1) << 1 |
                    (state.get("published", 0) & 1) << 2 |
                    (state.get("requested", 0) & 1) << 3 |
                    (state.get("previous", 0) & 1) << 4 |
                    (state.get("sampled", 0) & 1) << 5)
        if tag == 1:
            return (0x40 | (state.get("decoded", 0) & 7) |
                    (state.get("permissive", 0) & 1) << 3 |
                    (state.get("inhibited", 0) & 1) << 4 |
                    (state.get("forced_low", 0) & 1) << 5)
        if tag == 2:
            return 0x80 | min(state.get("mismatch", 0), 0x3F)
        return (0xC0 | (state.get("source_state", 0) & 7) |
                (state.get("mismatch", 0) >= 30) << 3 |
                (state.get("switch_command", 0) & 1) << 4 |
                (state.get("hold_phase", 0) & 1) << 5)

    def pwpck_commit(self, received):
        """Substitute only PCM key-running value 5 once pseudo mode begins."""
        if self.armed and self.phase >= PSEUDO_DARK and received == 5:
            return 8
        return received

    def clear(self, preserve_rs_inhibit=False):
        inhibit = self.rs_exit_inhibit if preserve_rs_inhibit else False
        self.armed = self.hold = False
        self.phase = 0
        self.latch_seen = self.pcm_seen = False
        self.confirm = self.contact_ticks = self.rfa_count = self.pseudo_count = 0
        self.rs_guard_announces = (False, False)
        self.trigger_fob_id = 0
        self.rs_exit_inhibit = inhibit
