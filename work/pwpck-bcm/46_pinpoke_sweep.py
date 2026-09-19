#!/usr/bin/env python3
"""pinpoke full sweep: drive each pad 0x00..0x7F HIGH for 2 s, watch for the click.

Uses the pinpoke cave arm cells (build_info_pinpoke.json):
    EN   0x40011068  enable
    PADN 0x40011069  target pad
    VAL  0x4001106A  0=low 1=high

Per pad:
  1) set PADN, VAL=1, EN=1   -> pad driven & held HIGH
  2) hold 2 s (operator watches / listens)
  3) VAL=0 for one beat      -> drive the SAME pad LOW (release, un-latch)
  4) advance PADN to next
Finally EN=0 to hand everything back to OEM.

Skips 0x7C by default (PH12 = PCM ignition wire, already known 12V) unless --include-7c.
Ctrl-C stops cleanly and disarms.  --start / --end to resume a partial sweep.
"""
import os, sys, time, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "work", "bench"))
sys.path.insert(0, os.path.join(ROOT, "work", "rs-trigger"))

import json
INFO = json.load(open(os.path.join(HERE, "build_info_pinpoke.json")))
EN, PADN, VAL = INFO["en"], INFO["padn"], INFO["val"]

from peeklib import Peeker
import importlib.util
spec = importlib.util.spec_from_file_location("poke381", os.path.join(ROOT, "work", "rs-trigger", "381_poke.py"))
poke381 = importlib.util.module_from_spec(spec); spec.loader.exec_module(poke381)
Poker = poke381.Poker


def portname(pad):
    return "P%s%d" % ("ABCDEFGHIJKLMNOP"[pad // 16], pad % 16)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", type=lambda s: int(s, 0), default=0x00)
    ap.add_argument("--end", type=lambda s: int(s, 0), default=0x7F)
    ap.add_argument("--hold", type=float, default=2.0, help="seconds high per pad")
    ap.add_argument("--include-7c", action="store_true", help="don't skip PH12/PCM-ign")
    a = ap.parse_args()

    with Peeker() as p:
        p.wake()
        pk = Poker(p)
        # arm: value high, enable on; PADN set per-iteration
        pk.poke8(VAL, 1)
        pk.poke8(EN, 1)
        print("=" * 60)
        print("PINPOKE SWEEP  pads 0x%02X..0x%02X   %.1fs each" % (a.start, a.end, a.hold))
        print("Tell me the pad# when the ignition relay lights up.")
        print("=" * 60)
        try:
            for pad in range(a.start, a.end + 1):
                if pad == 0x7C and not a.include_7c:
                    print("  pad 0x7C  %-5s  SKIP (PH12 = PCM ignition, known)" % portname(0x7C))
                    continue
                pk.poke8(PADN, pad)          # cave now actively drives this pad
                pk.poke8(VAL, 1)             # HIGH
                print("  pad 0x%02X  %-5s  HIGH  <-- watch" % (pad, portname(pad)), flush=True)
                time.sleep(a.hold)
                pk.poke8(VAL, 0)             # drive SAME pad low = release/un-latch
                time.sleep(0.15)
        except KeyboardInterrupt:
            print("\n[interrupted]")
        finally:
            pk.poke8(VAL, 0)
            pk.poke8(EN, 0)                  # disarm -> OEM control
            print("\ndisarmed (EN=0). Sweep done / stopped.")


if __name__ == "__main__":
    main()
