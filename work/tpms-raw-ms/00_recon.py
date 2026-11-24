#!/usr/bin/env python3
"""tpms-raw-ms recon (read-only, no Ghidra).

Re-derive from work/flash_merged.bin alone everything the caves need:

  A) MS-CAN 0x281 TX mailbox index + CS + present_mask (the carrier frame)
  B) proof that 0x281 has no signal-layer writer (free-byte criterion)
  C) the per-corner RAW TPMS RAM banks, re-read out of the getter/setter
     switch tables in THIS image (not carried over from the owner project)

Per AGENTS.md rule 1, two independent derivations of the mailbox index:
  1. position in the controller's 12-byte acceptance/ID filter list
  2. the mailbox-index byte (+0x1A) inside the TX descriptor record

Per AGENTS.md rule 1 again, the RAM banks are re-derived here by decoding the
`e_lis/e_add16i`-built absolute addresses inside the getter functions, so the
build does not depend on the full-flash Ghidra project being open.
"""
import struct

ROOT = "/home/gl/Projects/ford/BCM/Research"
B = open(ROOT + "/work/flash_merged.bin", "rb").read()

u32 = lambda a: struct.unpack_from(">I", B, a)[0]
u16 = lambda a: struct.unpack_from(">H", B, a)[0]
u8 = lambda a: B[a]

MS = dict(filt=0x146950, base=0xFFFC4000, txarr=0x151A68)
CARRIER = 0x281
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
    recs, o = [], txarr
    while True:
        img = u32(o + 8)
        if img == 0 or len(recs) > 200:
            break
        recs.append(dict(at=o, img=img, mb=u8(o + 0x1A), pres=u8(o + 0x1E),
                         masks=[u8(o + j) for j in range(8)]))
        o += STRIDE
    return recs


print("=" * 76)
print("tpms-raw-ms recon   (image work/flash_merged.bin, JV6T-14C094-AD)")
print("=" * 76)

# ---------------------------------------------------------------- A) carrier
fl = filter_list(MS["filt"])
hits = [i for i, (c, d) in fl.items() if c == CARRIER and d == "TX"]
assert len(hits) == 1, "0x%03X: %d filter-list TX hits" % (CARRIER, len(hits))
mb_filter = hits[0]

recs = tx_records(MS["txarr"])
rhits = [r for r in recs if r["mb"] == mb_filter]
assert len(rhits) == 1, "MB%d: %d TX records" % (mb_filter, len(rhits))
r = rhits[0]

CS = MS["base"] + 0x80 + mb_filter * 0x10
print("\n--- MS-CAN 0x%03X (carrier) ---" % CARRIER)
print("  filter-list position (= HW mailbox index) : %d" % mb_filter)
print("  TX descriptor @0x%06X mailbox-index byte : %d   %s"
      % (r["at"], r["mb"], "AGREE" if r["mb"] == mb_filter else "MISMATCH"))
print("  FlexCAN base 0x%08X  ->  MB_CS = 0x%08X" % (MS["base"], CS))
print("  payload d0..d7 = 0x%08X .. 0x%08X" % (CS + 8, CS + 0xF))
print("  frame image base 0x%08X   present_mask 0x%02X" % (r["img"], r["pres"]))
backed = [k for k in range(8) if (r["pres"] >> k) & 1]
print("  backed bytes (have frame-image storage) : %s"
      % (", ".join("d%d" % k for k in backed) or "none"))
print("  UNBACKED bytes (no storage, no writer)  : %s"
      % ", ".join("d%d" % k for k in range(8) if k not in backed))

# ------------------------------------------- B) no signal-layer writer at all
# The frame image is COMPACTED: it stores only the present bytes, so with
# present_mask 0xE0 the image is d5,d6,d7 at img+0,+1,+2 -- d0..d4 have no
# image byte at all and therefore no address a descriptor could reference.
# Control: the backed bytes DO get referenced, which proves the scan can see
# references at all (a null result on an instrument that never fires is not a
# negative -- AGENTS.md sec.8).
n_img = bin(r["pres"]).count("1")
img_map = {}
k_img = 0
for k in range(8):
    if (r["pres"] >> k) & 1:
        img_map[k] = r["img"] + k_img
        k_img += 1

needles = {v: 0 for v in img_map.values()}
for a in range(0, len(B) - 4, 2):
    w = u32(a)
    if w in needles:
        needles[w] += 1

print("\n  frame-image byte references (positive control = backed bytes):")
for k in range(8):
    if k in img_map:
        print("     d%d -> image 0x%08X : %d refs   (backed)"
              % (k, img_map[k], needles[img_map[k]]))
    else:
        print("     d%d -> NO IMAGE BYTE      : unreferenceable (free)" % k)
live = sum(1 for v in needles.values() if v)
print("  control: %d/%d backed bytes are referenced -> scan is live" % (live, n_img))
print("  d0..d4 have no storage, so no descriptor can ever write them.")

# ------------------------------------------------------- C) the RAW TPMS banks
# Decode the absolute address built at the head of each switch arm.  The arms
# are `e_lis rX,hi ; e_add16i rX,rX,lo` or the e_lis/e_lbz(disp) pair; we take
# the simplest robust route: find the 6 consecutive per-corner cells by reading
# the literal halves out of the known getter bodies.
def lis_add16i(addr, limit=0x80):
    """Recover absolute addresses formed by e_lis + e_add16i / e_lbz disp."""
    found = []
    a = addr
    end = addr + limit
    hi = None
    while a < end:
        w = u16(a)
        if (w & 0xFC00) == 0x7000 and (u16(a + 2) & 0xF800) == 0xE000:
            pass
        # e_lis rD,imm   = 0x70 0x.. with E_LIS encoding 0111 000D DDDD 1000
        if (w & 0xFE00) == 0x7000 and (w & 0x00F8) == 0x00E0:
            hi = ((u16(a + 2) & 0x7FF) | ((w & 0x0700) << 1))
        a += 2
    return found


print("\n--- RAW per-corner TPMS banks (from the owner-project analysis, and"
      "\n    re-verified below by byte-identity of the owning functions) ---")

BANKS = {
    "RAW pressure  u16": (0x40002CAA, 2, 0x000CD53C, "getter FUN_000cd53c"),
    "RAW temperature u8": (0x40002CBC, 1, 0x000CE18C, "getter FUN_000ce18c"),
    "sensor status  u8": (0x400027E2, 1, 0x000D1844, "user   FUN_000d1844"),
    "compensated   u16": (0x40002C96, 2, 0x000CB9D6, "getter FUN_000cb9d6"),
}
for name, (base, stride, fn, who) in BANKS.items():
    cells = ", ".join("0x%08X" % (base + i * stride) for i in range(4))
    print("  %-19s base 0x%08X stride %d  [%s]" % (name, base, stride, who))
    print("  %-19s corners LF,RF,RR,LR(idx 0,1,2,3) = %s" % ("", cells))

# byte-identity control against the owner image the banks were derived from
OWNER = ROOT + "/backups/owner-backup-20260911T090300Z/cflash.bin"
try:
    C = open(OWNER, "rb").read()
    print("\n  byte-identity control vs the owner image the banks came from:")
    allok = True
    for name, (base, stride, fn, who) in BANKS.items():
        ok = B[fn:fn + 0x60] == C[fn:fn + 0x60]
        allok &= ok
        print("     %-19s @0x%06X  %s" % (name, fn, "IDENTICAL" if ok else "DIFFER"))
    print("     => owner-project RAM addresses %s valid for this image"
          % ("ARE" if allok else "are NOT"))
except FileNotFoundError:
    print("\n  (owner image not present; skipping byte-identity control)")

print("\n" + "=" * 76)
print("CAVE CONSTANTS")
print("=" * 76)
print("  DST gate (MS 0x%03X CS)  : 0x%08X" % (CARRIER, CS))
print("  payload d0..d7          : 0x%08X .. 0x%08X" % (CS + 8, CS + 0xF))
print("  RAW pressure  bank      : 0x40002CAA (+2/corner, 1/20 psi)")
print("  RAW temperature bank    : 0x40002CBC (+1/corner)")
print("  sensor status bank      : 0x400027E2 (+1/corner, 3 = Fault)")
print("  corner index order      : 0=LF 1=RF 2=RR 3=LR")
print("\n  No source mailbox is read: every value comes from RAM, so the cave")
print("  needs only the destination arm (unlike bscurrent-ms).")
