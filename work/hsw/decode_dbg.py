#!/usr/bin/env python3
"""Decode a candump with the hsw DEBUG image (01_build_caves.py --debug): MS 0x281 = BCM heated-wheel internals.
usage: decode_dbg.py LOG      prints a change-only timeline of request, status and LIN 0x21 bytes.

0x281: d0..d3 last LIN0 TX copier source pointer, d4 copier call counter, d5 image 0x803, d6 image 0x805,
d7 LIN 0x32 status byte.  Prints a change-only timeline (pointer and counter excluded) and a pointer histogram.
"""
import re
import sys

rx = re.compile(r"\(([\d.]+)\) \w+ ([0-9A-F]+)#([0-9A-F]*)")
t0, prev = None, None
st: dict = {"req": None, "stat": None}
PTRS: dict = {}
CNT: set = set()
for line in open(sys.argv[1]):
    m = rx.match(line)
    if not m:
        continue
    t, i, d = float(m.group(1)), int(m.group(2), 16), bytes.fromhex(m.group(3))
    t0 = t if t0 is None else t0
    if i == 0x160 and d:
        st["req"] = (d[0] >> 2) & 3
    elif i == 0x280 and d:
        st["stat"] = (d[0] >> 6) & 1
    elif i == 0x281 and len(d) == 8:
        ptr = int.from_bytes(d[0:4], "big")
        PTRS[ptr] = PTRS.get(ptr, 0) + 1
        CNT.add(d[4])
        row = ("req=%s stat=%s | image 803=%02X 805=%02X | LIN32 status=%02X"
               % (st["req"], st["stat"], d[5], d[6], d[7]))
        if row != prev:
            print("%8.2f %s" % (t - t0, row))
            prev = row

print("copier source pointers seen:", {hex(k): v for k, v in sorted(PTRS.items())})
print("distinct call-counter values:", len(CNT))
