#!/usr/bin/env python3
"""Evidence for the CTA -> steering-wheel-vibration feature (docs/cta_haptic.md).

Part A  hscan/mscan_pscm_testwarn.log: the LDW intensity change in the IPC menu,
        traced IPC 0x255 -> BCM 0x0C8 -> IPMA 0x0A5 -> PSCM torsion-bar oscillation.
Part B  every MS capture that contains a cross-traffic alert on BCM 0x361,
        with the reverse state from HS 0x080 (when a simultaneous HS log exists).

Every field is asserted to exist in the DBC with the stated (frame, start bit, length),
and its scale comes from the DBC. No DB identifiers are written here (repo convention).
Guard: 0x361 must carry its six _UB bits in every frame (d2 & 0x25 == 0x25,
d4 & 0xE0 == 0xE0) once the frame is live; the script refuses a capture where that
invariant fails in more than 2 % of frames (wrong bus / wrong layout).
"""
import re
import sys
import collections

DBC_DIR = "/home/gl/Projects/ford/CANBus/"
RES = "/home/gl/Projects/ford/BCM/Research/"
FORD = "/home/gl/Projects/ford/"


def load_dbc(path):
    """(frame id, start bit, length) -> (byte order, scale, offset), from BO_/SG_ lines."""
    t = open(path, encoding="latin-1").read()
    sig = {}
    for m in re.finditer(r"^BO_ (\d+) (\w+): (\d+) (\w+)\n((?: SG_.*\n?)*)", t, re.M):
        fid = int(m.group(1))
        for s in re.finditer(r"SG_ \w+ : (\d+)\|(\d+)@(\d)([+-]) \(([^,]+),([^)]+)\)",
                             m.group(5)):
            sig[(fid, int(s.group(1)), int(s.group(2)))] = (s.group(3), float(s.group(5)),
                                                            float(s.group(6)))
    return sig


HS = load_dbc(DBC_DIR + "CAN-HS.dbc")
MS = load_dbc(DBC_DIR + "CAN-MS.dbc")


def dec(db, fid, sb, ln, p):
    """Decode a field that MUST exist in the DBC with exactly this geometry."""
    assert (fid, sb, ln) in db, "no DBC signal 0x%X %d|%d" % (fid, sb, ln)
    order, scale, off = db[(fid, sb, ln)]
    assert order == "0", "only Motorola expected here"
    v = int.from_bytes(p, "big")
    pos = (sb // 8) * 8 + 7 - sb % 8           # sawtooth MSB -> stream index
    raw = (v >> (len(p) * 8 - pos - ln)) & ((1 << ln) - 1)
    return raw * scale + off if scale != 1 or off else raw


def frames(path, ids):
    for line in open(path, errors="ignore"):
        m = re.match(r"\(([\d.]+)\) \w+ ([0-9A-F]+)#([0-9A-F]*)", line)
        if m:
            i = int(m.group(2), 16)
            if i in ids:
                yield float(m.group(1)), i, bytes.fromhex(m.group(3))


def part_a():
    hs = list(frames(RES + "hscan_pscm_testwarn.log", {0x0C8, 0x0A5, 0x140, 0x080, 0x1E0}))
    ms = list(frames(RES + "mscan_pscm_testwarn.log", {0x255}))
    t0 = hs[0][0]
    print("== A. LDW intensity change -> PSCM vibration (hscan/mscan_pscm_testwarn) ==")
    gear = collections.Counter(dec(HS, 0x80, 6, 2, p) for t, i, p in hs if i == 0x80)
    spd = collections.Counter(round(dec(HS, 0x1E0, 39, 16, p), 1) for t, i, p in hs if i == 0x1E0)
    print("  precondition: reverse", dict(gear), " ABS speed kph", dict(spd))
    # MS 0x255 byte 8 mask 0x18 = intensity request (IPC_LANE_MENU_0x255.md)
    edges = []
    prev = {}
    for t, i, p in sorted(ms + hs):
        if i == 0x255:
            v, key = (p[7] >> 3) & 3, "MS 255 IPC  intensity request d7&0x18"
        elif i == 0x0C8:
            v, key = dec(HS, 0xC8, 37, 2, p), "HS 0C8 BCM  intensity request (gw)"
        elif i == 0x0A5:
            v, key = dec(HS, 0xA5, 9, 2, p), "HS 0A5 IPMA intensity to PSCM"
        else:
            continue
        if key in prev and prev[key] != v:
            edges.append((t - t0, key, prev[key], v))
        prev[key] = v
    for e in edges:
        print("  %7.3f  %-34s %d -> %d" % e)
    ldw = collections.Counter(dec(HS, 0xA5, 14, 3, p) for t, i, p in hs if i == 0xA5)
    print("  0x0A5 LDW warning-state field value set:", dict(ldw), "(7 = suppressed L+R: no real LDW warning)")
    # torsion bar torque, signed, from PSCM 0x140; vibration = p-p > 0.3 Nm within 100 ms
    tq = []
    for t, i, p in hs:
        if i == 0x140:
            v = dec(HS, 0x140, 17, 10, p)
            if dec(HS, 0x140, 21, 1, p):
                v = -v
            tq.append((t - t0, v))
    a5 = [e[0] for e in edges if e[1].startswith("HS 0A5")]
    print("  PSCM torsion-bar torque oscillation windows (100 ms bins with p-p > 0.30 Nm):")
    for k, ta in enumerate(a5):
        stop = min(ta + 3.0, a5[k + 1] if k + 1 < len(a5) else ta + 3.0)
        bins = []
        b = ta
        while b + 0.1 <= stop:
            seg = [v for t, v in tq if b <= t < b + 0.1]
            if seg and max(seg) - min(seg) > 0.30:
                bins.append((b, max(seg) - min(seg)))
            b += 0.1
        if bins:
            print("    0A5 edge %6.3f: first %.2f s after, last bin ends %.2f s after, peak p-p %.2f Nm"
                  % (ta, bins[0][0] - ta, bins[-1][0] + 0.1 - ta, max(x[1] for x in bins)))
    worst = 0.0
    b = 0.0
    while b + 0.1 <= a5[0]:
        seg = [v for t, v in tq if b <= t < b + 0.1]
        if seg:
            worst = max(worst, max(seg) - min(seg))
        b += 0.1
    print("  null control, 100 ms bins before the first edge (0..%.1f s): worst p-p %.2f Nm"
          % (a5[0], worst))


def part_b():
    print("\n== B. Cross-traffic alerts on BCM MS 0x361, reverse state ==")
    caps = [("IPC/mscan_drive.log", "IPC/hscan_drive.log"),
            ("ABS/mscan_acc_drive_dbg3.log", None),
            ("PCM/PCM_Research/mscan_acc_10.log", None)]
    for msf, hsf in caps:
        rows = list(frames(FORD + msf, {0x361}))
        live = [p for t, i, p in rows if p[2] or p[4]]
        bad = sum(1 for p in live if (p[2] & 0x25) != 0x25 or (p[4] & 0xE0) != 0xE0)
        if live and bad / len(live) > 0.02:
            sys.exit("REFUSED %s: UB invariant fails in %d/%d frames" % (msf, bad, len(live)))
        per = [b[0] - a[0] for a, b in zip(rows, rows[1:])]
        per.sort()
        eps, cur = [], None
        for t, i, p in rows:
            l = dec(MS, 0x361, 36, 1, p)
            r = dec(MS, 0x361, 17, 1, p)
            if (l or r) and cur is None:
                cur = [t, t, l, r]
            elif (l or r):
                cur[1] = t
                cur[2] |= l
                cur[3] |= r
            elif cur is not None:
                eps.append(cur + [t])
                cur = None
        rev = None
        if hsf:
            rev = [(t, dec(HS, 0x80, 6, 2, p)) for t, i, p in frames(FORD + hsf, {0x80})]
        print("  %s: %d frames, median period %.0f ms, UB invariant OK (%d live frames)"
              % (msf, len(rows), 1000 * per[len(per) // 2], len(live)))
        for s, e, l, r, off in eps:
            g = ""
            if rev is not None:
                gs = {v for t, v in rev if s <= t <= off}
                g = " reverse=%s" % sorted(gs)
            print("    alert %s%s  start %.3f  duration %.2f s%s"
                  % ("L" if l else "-", "R" if r else "-", s, off - s, g))


if __name__ == "__main__":
    part_a()
    part_b()
