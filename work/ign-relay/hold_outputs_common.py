#!/usr/bin/env python3
"""Shared protocol constants and executable model for the hold-output test."""

MAGIC = 0xA55A3CC3
OFF_TICK_LIMIT = 500

TEST_ARM = 0x40011100
TEST_MODE_REQ = 0x40011104
LATCH_HOOK_SEEN = 0x40011105
OFF_EXPIRED = 0x40011106
OFF_RESERVED = 0x40011107
OFF_TICKS = 0x40011108

IGN_CODE = 0x40002E3F
LATCH_SERVICE_STATE = 0x400043F4
LATCH_IGN_CACHE = 0x400043F5
LATCH_FUEL_CACHE = 0x400043F6


class ModelState:
    def __init__(self, mode_req=0, hook_seen=0, off_expired=0,
                 off_ticks=0):
        self.mode_req = mode_req
        self.hook_seen = hook_seen
        self.off_expired = off_expired
        self.off_ticks = off_ticks


def latch_tick(state, arm, request):
    """Model Hook A's view of the native latch request byte."""
    if arm == MAGIC:
        state.hook_seen = 1
        request |= 0x44
    else:
        state.hook_seen = 0
    return request & 0xFF, state


def ignition_tick(state, arm, oem_ign):
    """Model Hook C, including the bounded-Off expiry latch."""
    if state.mode_req == 0:
        state.off_ticks = 0
        state.off_expired = 0

    if (arm == MAGIC and state.mode_req == 1 and
            state.hook_seen == 1 and state.off_expired == 0):
        state.off_ticks += 1
        if state.off_ticks <= OFF_TICK_LIMIT:
            return 1, state
        state.off_expired = 1
        state.off_ticks = 0
    elif arm != MAGIC:
        state.off_ticks = 0

    return oem_ign, state
