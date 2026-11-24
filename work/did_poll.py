#!/usr/bin/env python3
"""Poll one DID and print byte changes with timestamps (read-only: 10 03, 22, 3E 80).
usage: did_poll.py DID SECONDS [period_s]"""
import sys, time
sys.path.insert(0, __import__("os").path.dirname(__file__))
from did_snapshot import open_isotp, req

did = int(sys.argv[1], 16); dur = float(sys.argv[2]); per = float(sys.argv[3]) if len(sys.argv) > 3 else 0.2
s = open_isotp(); print("10 03 ->", req(s, b"\x10\x03").hex(), flush=True)
t0 = time.time(); prev = None; n = 0; last_tp = t0
while time.time() - t0 < dur:
    if time.time() - last_tp > 2: s.send(b"\x3E\x80"); last_tp = time.time()
    r = req(s, bytes([0x22, did >> 8, did & 0xFF])); n += 1
    if r and r[0] == 0x62:
        v = r[3:]
        if prev is None:
            print("%7.2f init d8=%02X bit40=%d" % (time.time() - t0, v[8], v[8] >> 6 & 1), flush=True)
        elif v[8] != prev[8]:
            print("%7.2f d8 %02X->%02X bit40=%d" % (time.time() - t0, prev[8], v[8], v[8] >> 6 & 1), flush=True)
        prev = v
    time.sleep(per)
req(s, b"\x10\x01"); print("reads", n, flush=True)
