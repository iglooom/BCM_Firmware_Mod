#!/usr/bin/env python3
"""Read-only capture of the upstream Start/Stop contact state.

Run `contacts` first while pressing the physical button once. It measures its
actual vector cadence; if that cadence is too slow to resolve the debounce
histories, use the result only as a coarse trace and escalate to an in-firmware
ring buffer rather than inferring missing edges.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "work", "bench"))
from peeklib import Peeker  # noqa: E402

CONTACT_WORDS = (0x40004310, 0x40004314, 0x40003D73,
                 0x40003BA9, 0x40002E3F)
VECTOR_WORDS = tuple(range(0x40009760, 0x4000979C, 4)) + (
    0x40004310, 0x40004314, 0x40003D73, 0x40002E53,
    0x40003C49, 0x40003BA9, 0x40002E3F)


def decode_contacts(words):
    h7 = words[0x40004310]
    h6 = words[0x40004314]
    d73 = words[0x40003D73][0]
    phase_word = words[0x40003BA9]
    ign_word = words[0x40002E3F]
    return {
        "hist_b7": h7.hex(), "hist_b6": h6.hex(),
        "d73": d73, "contact_b7": (d73 >> 7) & 1,
        "contact_b6": (d73 >> 6) & 1,
        "contact_b5": (d73 >> 5) & 1,
        "phase": phase_word[0], "qf_418a": phase_word[3],
        "ign": ign_word[0], "ign_mirror": ign_word[2],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("contacts", "vector"))
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--iface", default="can0")
    ap.add_argument("--out", help="JSON output path")
    args = ap.parse_args()
    addresses = CONTACT_WORDS if args.mode == "contacts" else VECTOR_WORDS
    stamp = time.strftime("%Y%m%dT%H%M%S")
    out = args.out or os.path.join(HERE, "key_%s_%s.json" % (args.mode, stamp))
    rows = []
    with Peeker(iface=args.iface) as p:
        p.assert_live()
        print("Capturing %s for %.1fs; press the PHYSICAL Start/Stop button once." %
              (args.mode, args.seconds))
        start = time.monotonic(); last = None
        while time.monotonic() - start < args.seconds:
            t0 = time.monotonic()
            words = {a: p.read(a) for a in addresses}
            t1 = time.monotonic()
            raw = {"0x%08X" % a: words[a].hex() for a in addresses}
            decoded = decode_contacts(words) if args.mode == "contacts" else None
            signature = decoded if decoded is not None else raw
            row = {"t": t1 - start, "scan_s": t1 - t0,
                   "raw": raw, "decoded": decoded}
            rows.append(row)
            if signature != last:
                if decoded is not None:
                    print("  %+7.3fs scan=%5.1fms b7/b6=%d/%d qf=%d phase=%d ign=%d hist=%s/%s" %
                          (row["t"], row["scan_s"] * 1000,
                           decoded["contact_b7"], decoded["contact_b6"],
                           decoded["qf_418a"], decoded["phase"], decoded["ign"],
                           decoded["hist_b7"], decoded["hist_b6"]))
                else:
                    changed = [] if last is None else [k for k, v in raw.items()
                                                        if last.get(k) != v]
                    print("  %+7.3fs scan=%5.1fms changed=%s" %
                          (row["t"], row["scan_s"] * 1000,
                           ",".join(changed) if changed else "baseline"))
                last = signature
    payload = {"mode": args.mode, "seconds": args.seconds,
               "addresses": ["0x%08X" % a for a in addresses], "rows": rows}
    with open(out, "w") as fh:
        json.dump(payload, fh, indent=1)
    worst = max(r["scan_s"] for r in rows) if rows else 0
    mean = sum(r["scan_s"] for r in rows) / len(rows) if rows else 0
    print("saved", out)
    print("samples=%d mean_scan=%.1fms worst_scan=%.1fms" %
          (len(rows), mean * 1000, worst * 1000))
    if args.mode == "contacts" and mean > 0.005:
        print("WARNING: cadence exceeds 5ms; a missed mismatch edge is INCONCLUSIVE, not negative.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
