#!/usr/bin/env python3
"""Shared constants/model for V2's virtual Start/Stop-button pulse."""

MAGIC = 0xA55A3CC3
BUTTON_PRESSED = 2
BUTTON_PULSE_TICKS = 20

TEST_ARM = 0x40011100
TEST_MODE_REQ = 0x40011104
LATCH_HOOK_SEEN = 0x40011105
PULSE_EXPIRED = 0x40011106
PULSE_TICKS = 0x40011108
BUTTON_HOOK_SEEN = 0x4001110A
BUTTON_SHADOW = 0x4001110B

IGN_CODE = 0x40002E3F
IGN_PHASE_SELECTOR = 0x40003BA9
REAL_BUTTON_VALUE = 0x40003BAC
LATCH_SERVICE_STATE = 0x400043F4
LATCH_IGN_CACHE = 0x400043F5
LATCH_FUEL_CACHE = 0x400043F6


class ModelState:
    def __init__(self, mode_req=0, hook_seen=0, expired=0,
                 pulse_ticks=0):
        self.mode_req = mode_req
        self.hook_seen = hook_seen
        self.expired = expired
        self.pulse_ticks = pulse_ticks


def button_tick(state, arm, oem_button):
    """Model the r28 pointer hook's bounded decoded-button substitution."""
    if arm != MAGIC:
        state.hook_seen = 0
        state.pulse_ticks = 0
        return oem_button, state

    state.hook_seen = 1
    if state.mode_req == 0:
        state.expired = 0
        state.pulse_ticks = 0
        return oem_button, state

    if state.mode_req != 1 or state.expired:
        return oem_button, state

    if state.pulse_ticks >= BUTTON_PULSE_TICKS:
        state.expired = 1
        state.pulse_ticks = 0
        return oem_button, state

    state.pulse_ticks += 1
    return BUTTON_PRESSED, state
