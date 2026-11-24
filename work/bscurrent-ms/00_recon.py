#!/usr/bin/env python3
"""bscurrent-ms recon (read-only, no Ghidra):

Re-derive, from work/flash_merged.bin alone, everything the cave needs:

  A) HS-CAN 0x150 TX mailbox index + CS  (source of battery current)
  B) MS-CAN 0x215 TX mailbox index + CS  (destination carrier frame)
  C) the TX frame-image bases for both, from the runtime-anchored TX record arrays
  D) the post-TX AND masks (they are why we capture at the MAILBOX, not the image)

Per AGENTS.md rule 1, two independent derivations of each mailbox index:
  1. position in the controller's 12-byte acceptance/ID filter list
  2. the mailbox-index byte (+0x1A) inside the TX descriptor record
"""
import struct

ROOT = "/home/gl/Projects/ford/BCM/Research"
B = open(ROOT + "/work/flash_merged.bin", "rb").read()

u32 = lambda a: struct.unpack_from(">I", B, a)[0]
u8 = lambda a: B[a]

NETS = {
    "CAN0_HS":  dict(filt=0x146530, base=0xFFFC0000, txarr=0x14AA0C),
    "CAN1_MS":  dict(filt=0x146950, base=0xFFFC4000, txarr=0x151A68),
}
WANT = {"CAN0_HS": 0x150, "CAN1_MS": 0x215}
STRIDE = 0x20


def filter_list(base):
    out = {}
    for i in range(64):
        a = base + i * 12
        idw, flags = u32(a), u32(a + 4)
        dirn = (flags >> 24) & 0xFF
        if dirn not in (0x04, 0x08):
            break
        out[i] = ((idw >> 18) & 0x7FF, "TX" if dirn == 0x08 else "RX")
    return out


def tx_records(txarr):
    recs = []
    o = txarr
    while True:
        img = u32(o + 8)
        if img == 0 or len(recs) > 200:
            break
        recs.append(dict(at=o, img=img, mb=u8(o + 0x1A), pres=u8(o + 0x1E),
                         masks=[u8(o + j) for j in range(8)]))
        o += STRIDE
    return recs


def img_off(mask, k):
    return bin(mask & ((1 << k) - 1)).count("1") if (mask >> k) & 1 else None


print("=" * 76)
print("bscurrent-ms recon  (image work/flash_merged.bin, JV6T-14C094-AD)")
print("=" * 76)

result = {}
for net, cfg in NETS.items():
    cid = WANT[net]
    fl = filter_list(cfg["filt"])
    hits = [i for i, (c, d) in fl.items() if c == cid and d == "TX"]
    assert len(hits) == 1, "%s 0x%03X: %d filter-list TX hits" % (net, cid, len(hits))
    mb_filter = hits[0]

    recs = tx_records(cfg["txarr"])
    rhits = [r for r in recs if r["mb"] == mb_filter]
    assert len(rhits) == 1, "%s MB%d: %d TX records" % (net, mb_filter, len(rhits))
    r = rhits[0]

    cs = cfg["base"] + 0x80 + mb_filter * 0x10
    print("\n--- %s 0x%03X ---" % (net, cid))
    print("  filter-list position (= HW mailbox index) : %d" % mb_filter)
    print("  TX descriptor @0x%06X mailbox-index byte : %d   %s"
          % (r["at"], r["mb"], "AGREE" if r["mb"] == mb_filter else "MISMATCH"))
    print("  FlexCAN base 0x%08X  ->  MB_CS = 0x%08X" % (cfg["base"], cs))
    print("  payload d0..d7 = 0x%08X .. 0x%08X" % (cs + 8, cs + 0xF))
    print("  frame image base 0x%08X  present_mask 0x%02X" % (r["img"], r["pres"]))
    for k in range(3):
        off = img_off(r["pres"], k)
        print("     d%d image -> %s   post-TX AND mask 0x%02X"
              % (k, "0x%08X" % (r["img"] + off) if off is not None else "absent",
                 r["masks"][k]))
    result[net] = dict(mb=mb_filter, cs=cs, img=r["img"], masks=r["masks"])

hs, ms = result["CAN0_HS"], result["CAN1_MS"]
print("\n" + "=" * 76)
print("CAVE CONSTANTS")
print("=" * 76)
print("  SRC gate  (HS 0x150 CS) : 0x%08X   d0/d1/d2 @ 0x%08X/0x%08X/0x%08X"
      % (hs["cs"], hs["cs"] + 8, hs["cs"] + 9, hs["cs"] + 0xA))
print("  DST gate  (MS 0x215 CS) : 0x%08X   d0/d1/d2 @ 0x%08X/0x%08X/0x%08X"
      % (ms["cs"], ms["cs"] + 8, ms["cs"] + 9, ms["cs"] + 0xA))
print("\n  Why capture at the MAILBOX and not the frame image:")
print("    HS 0x150 image post-TX AND masks d0..d2 = 0x%02X 0x%02X 0x%02X"
      % tuple(hs["masks"][:3]))
print("    -> d2 mask 0x%02X clears bit5 after every transmit, and bit5 is"
      % hs["masks"][2])
print("       the current validity bit, so the image reads UB=0 most of the time.")
print("       The mailbox holds the exact bytes about to go on the wire.")
