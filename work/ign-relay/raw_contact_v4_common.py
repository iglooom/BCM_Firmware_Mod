#!/usr/bin/env python3
"""Protocol constants and executable model for V4 raw-contact injection."""

MAGIC = 0xA55A3CC3
CONTACT_MASK = 0x6000
PRESS_TICKS = 60

TEST_ARM = 0x40011100
TEST_MODE_REQ = 0x40011104
LATCH_HOOK_SEEN = 0x40011105
PULSE_EXPIRED = 0x40011106
PULSE_TICKS = 0x40011108
CONTACT_HOOK_SEEN = 0x4001110A

RAW_INPUT_WORD = 0x40007A06
DEBOUNCED_CONTACTS = 0x40003D73
CONTACT_HISTORY_A = 0x40004310
CONTACT_HISTORY_B = 0x40004314
KEY_QF = 0x40002E53
IGN_PHASE_SELECTOR = 0x40003BA9
IGN_CODE = 0x40002E3F
LATCH_SERVICE_STATE = 0x400043F4
LATCH_IGN_CACHE = 0x400043F5
LATCH_FUEL_CACHE = 0x400043F6


class ModelState:
    def __init__(self, mode_req=0, hook_seen=0, latch_hook_seen=0,
                 expired=0, sequence_tick=0):
        self.mode_req = mode_req
        self.hook_seen = hook_seen
        self.latch_hook_seen = latch_hook_seen
        self.expired = expired
        self.sequence_tick = sequence_tick


def raw_input_tick(state, arm, oem_word):
    """Model one execution of the raw-input writer hook."""
    oem_word &= 0xFFFF
    if arm != MAGIC:
        state.hook_seen = 0
        state.sequence_tick = 0
        return oem_word, state
    state.hook_seen = 1
    if state.mode_req == 0:
        state.expired = 0
        state.sequence_tick = 0
        return oem_word, state
    if state.mode_req != 1 or state.expired or state.latch_hook_seen != 1:
        state.sequence_tick = 0
        return oem_word, state
    if state.sequence_tick >= PRESS_TICKS:
        state.expired = 1
        state.sequence_tick = 0
        return oem_word, state
    state.sequence_tick += 1
    return oem_word | CONTACT_MASK, state
