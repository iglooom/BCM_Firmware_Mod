#!/usr/bin/env python3
"""V3 model: measured 3-tick press, 18-tick gap, 3-tick press."""
MAGIC = 0xA55A3CC3
PRESS_TICKS = 3
GAP_TICKS = 18
TOTAL_TICKS = PRESS_TICKS * 2 + GAP_TICKS

class ModelState:
    def __init__(self, mode_req=0, hook_seen=0, expired=0, sequence_tick=0):
        self.mode_req=mode_req; self.hook_seen=hook_seen
        self.expired=expired; self.sequence_tick=sequence_tick

def button_tick(s, arm, oem):
    if arm != MAGIC:
        s.hook_seen=0; s.sequence_tick=0; return oem,s
    s.hook_seen=1
    if s.mode_req == 0:
        s.expired=0; s.sequence_tick=0; return oem,s
    if s.mode_req != 1 or s.expired: return oem,s
    if s.sequence_tick >= TOTAL_TICKS:
        s.expired=1; s.sequence_tick=0; return oem,s
    t=s.sequence_tick; s.sequence_tick += 1
    press = t < PRESS_TICKS or t >= PRESS_TICKS + GAP_TICKS
    return (2 if press else oem),s
