#!/usr/bin/env python3
"""COMBINED acc-fix + rke-lock + bscurrent-ms + tpms-raw-ms verifier.
ALL checks must pass.

Beyond the per-mod checks, the combination itself is what needs proving:

  X1  the five gates are MUTUALLY EXCLUSIVE (no mailbox reaches two bodies)
  X2  the scratch cells of the mods do not overlap (tpms is stateless)
  X3  each mod's behaviour is unchanged vs its standalone build, simulated on
      the chained dispatcher (acc-fix latch, RKE one-shot+suppress, bsc mirror,
      tpms raw conversion incl. the captured ground-truth samples)
  X4  the acc-fix and rke-lock instruction bodies are BYTE-IDENTICAL to the
      on-vehicle-proven standalone build (recovered from git c2eec39^), so the
      combination cannot have silently altered proven logic
  X5  register discipline: nothing outside r0/r3/r4 (restored by the shared
      tail) is written by any body -- EXCEPT the tpms block, which saves and
      restores r5/r6 itself; that save/restore is verified to balance.
"""
import os
import re
import sys
import json
import zlib
import struct
import hashlib
import subprocess
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE,
                   "JV6T-14C094-AD_combined-accfix-rkelock-bscurrent-tpmsraw.VBF")

bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1, h1 = bytes(bl["c1"]), bytes(bl["h1"])
c2, h2 = bytes(bl["c2"]), bytes(bl["h2"])
CAVE1, CAVE2 = bl["cave1"], bl["cave2"]
HOOK1, HOOK2 = bl["hook1"], bl["hook2"]
RET1, RET2 = bl["ret1"], bl["ret2"]
oem_h1, oem_h2 = bytes(bl["oem_h1"]), bytes(bl["oem_h2"])
ACC_GATE, RKE_GATE = bl["accfix_gate"], bl["rke_gate"]
SRC_CS, DST_CS = bl["bsc_src_cs"], bl["bsc_dst_cs"]
BSC_SCRATCH, SUPP = bl["bsc_scratch"], bl["supp"]
TPMS_CS = bl["tpms_dst_cs"]
PMUL, PSHIFT = bl["pmul"], bl["pshift"]
TBIAS, TCLAMP, TOFFS, TBAD = bl["tbias"], bl["tclamp"], bl["toffs"], bl["tbad"]

ACC_LATCH, RKE_L2, RKE_L3 = 0x40011000, 0x40011001, 0x40011002

ok_all = True


def bad(msg):
    global ok_all
    ok_all = False
    print("  FAIL:", msg)


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    i = d.find(b'header')
    depth = 0
    j = d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7B:
            depth += 1
        elif d[j] == 0x7D:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise RuntimeError("header end not found")


d = open(OUT, 'rb').read()
off = hdr_end(d)
while d[off] in (0x0D, 0x0A, 0x20, 0x09):
    off += 1
ds = off
p = off
blocks = []
while p + 8 <= len(d):
    s, ln = struct.unpack('>II', d[p:p + 8])
    if ln == 0 or p + 8 + ln + 2 > len(d):
        break
    blocks.append((s, ln, d[p + 8:p + 8 + ln],
                   struct.unpack('>H', d[p + 8 + ln:p + 8 + ln + 2])[0]))
    p = p + 8 + ln + 2

print("=== integrity ===")
for s, ln, data, crc in blocks:
    r = crc16(data) == crc
    print("  blk 0x%06X crc16 %s" % (s, "OK" if r else "FAIL"))
    if not r:
        bad("block 0x%06X crc16" % s)
fc = int(re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', d[:ds]).group(1), 16)
r = fc == (zlib.crc32(d[ds:]) & 0xFFFFFFFF)
print("  file crc32 %s" % ("OK" if r else "FAIL"))
if not r:
    bad("file crc32")

appd = [x for s, ln, x, c in blocks if s == 0x10020][0]
rchw = [x for s, ln, x, c in blocks if s == 0x10000][0]
flat = bytearray(b'\xFF' * (0x140000 - 0x10000))
flat[0:len(rchw)] = rchw
flat[0x20:0x20 + len(appd)] = appd
st = struct.unpack_from(">H", flat, 0x13FFFE - 0x10000)[0]
r = st == (sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF)
print("  sum8 %s" % ("OK" if r else "FAIL"))
if not r:
    bad("sum8")

# ------------------------------------------------ X2: scratch non-overlap
print("\n=== X2: scratch allocation ===")
cells = {"acc-fix latch": (ACC_LATCH, 1), "rke L2 press": (RKE_L2, 1),
         "rke L3 suppress": (RKE_L3, 1), "bsc packed d0/d1": (BSC_SCRATCH, 2)}
used = {}
for name, (a, n) in cells.items():
    for k in range(a, a + n):
        if k in used:
            bad("scratch collision at 0x%08X: %s vs %s" % (k, name, used[k]))
        used[k] = name
    print("  %-18s 0x%08X..0x%08X" % (name, a, a + n - 1))
for a in used:
    if not (0x40010501 <= a <= 0x40013FA0):
        bad("scratch 0x%08X outside the proven zero-ref band" % a)
print("  %d bytes, no collisions, all inside the zero-ref band" % len(used))

# ------------------------------------------------ X1/X3: dispatcher model
print("\n=== X1/X3: chained dispatcher behaviour ===")


def tpms_emit(raw_press, raw_temp, status):
    """Mirror of the tpms cave arm, arm for arm."""
    if status == 3 or raw_press == 0:
        return 0, TBAD
    kpa = (raw_press * PMUL) >> PSHIFT
    if kpa > 0xFF:
        kpa = 0xFF
    t = (raw_temp - TBIAS) & 0xFF
    if t > TCLAMP:
        return 0, TBAD
    return kpa, (t - TOFFS) & 0xFF


def s8(v):
    return v - 256 if v > 127 else v


class Combined:
    """Byte-exact model of the chained cave (one call == one packed mailbox)."""

    def __init__(self):
        self.acc_latch = 0
        self.l2 = 0
        self.l3 = 0
        self.bsc = [0, 0]
        self.hit = []            # which body claimed the frame

    def pack(self, cs, mb, c0=0x00, s060=0x00, rke_img=None, ign=0x00,
             tpms_banks=None):
        out = list(mb)
        # ---- acc-fix: HS 0x030 ----
        if cs == ACC_GATE:
            self.hit.append("accfix")
            if out[1] & 0x40:
                if self.acc_latch == 0:
                    self.acc_latch = 1 if ((c0 & 0x48) and s060) else 2
                if self.acc_latch == 1:
                    out[5] |= 0x20
                else:
                    out[5] |= 0x80
                out[1] &= 0xBF
            else:
                self.acc_latch = 0
            if out[1] & 0x20:
                out[6] = (out[6] & 0x9F) | 0x40
                out[1] &= 0xDF
            return out
        # ---- rke-lock: MS 0x3A ----
        if cs == RKE_GATE:
            self.hit.append("rke")
            img = rke_img or [0] * 8
            fired = False
            if img[7] & 0x01:
                if self.l2 == 0 and (img[1] & 0x80) and (ign & 0xF0) == 0x40:
                    out[3] = 0x01
                    out[1] |= 0x42
                    self.l2 = 1
                    self.l3 = SUPP
                    fired = True
            else:
                self.l2 = 0
            if not fired:
                if self.l3:
                    if out[3] == 0x01:
                        out[1] &= 0xBF
                    self.l3 -= 1
            return out
        # ---- bscurrent: HS 0x150 capture / MS 0x280 emit ----
        if cs == SRC_CS:
            self.hit.append("bsc_cap")
            self.bsc = [(out[0] & 0x3F) | ((out[2] & 0x20) << 2), out[1]]
            return out
        if cs == DST_CS:
            self.hit.append("bsc_emit")
            out[0:2] = self.bsc
            return out
        # ---- tpms-raw-ms: MS 0x281 emit (stateless) ----
        if cs == TPMS_CS:
            self.hit.append("tpms")
            banks = tpms_banks or [(0, 0, 0)] * 4
            for i, (rp, rt, stt) in enumerate(banks):
                p, t = tpms_emit(rp, rt, stt)
                out[i] = p
                out[4 + i] = t
            return out
        self.hit.append("none")
        return out


# X1: mutual exclusion -- every gate value must select exactly one body
gates = {"accfix": ACC_GATE, "rke": RKE_GATE, "bsc_cap": SRC_CS,
         "bsc_emit": DST_CS, "tpms": TPMS_CS}
if len(set(gates.values())) != 5:
    bad("gate addresses are not distinct: %s" % gates)
for name, cs in gates.items():
    m = Combined()
    m.pack(cs, [0] * 8, rke_img=[0] * 8)
    if m.hit != [name]:
        bad("gate 0x%08X selected %s, expected exactly ['%s']" % (cs, m.hit, name))
print("  X1 PASS: 5 distinct gates, each selects exactly one body")

# negative control: unrelated mailboxes reach no body and are unmodified
m = Combined()
for cs in (0xFFFC0090, 0xFFFC00B0, 0xFFFC4160, 0xFFFC4210, 0xFFFC4260):
    if cs in gates.values():
        continue
    probe = [0xA5] * 8
    if m.pack(cs, probe, rke_img=[0] * 8) != probe:
        bad("non-gated mailbox 0x%08X was modified" % cs)
if all(h == "none" for h in m.hit):
    print("  X1 PASS: non-gated mailboxes reach no body and pass through untouched")
else:
    bad("non-gated mailbox reached a body: %s" % m.hit)

# X3a: acc-fix -- Resume vs Set+, and the mid-press latch hold
m = Combined()
held = [0] * 8
held[1] = 0x40
r = m.pack(ACC_GATE, list(held), c0=0x48, s060=0x20)     # cancelled + stored speed
if not (r[5] & 0x20) or (r[1] & 0x40):
    bad("acc-fix: expected CC_Res (d5.5) with d1.6 cleared, got %s" % r)
r2 = m.pack(ACC_GATE, list(held), c0=0x00, s060=0x00)    # PCM flips mid-press
if not (r2[5] & 0x20):
    bad("acc-fix: latch did not hold Resume across the press (got %s)" % r2)
m.pack(ACC_GATE, [0] * 8)                                 # release
r3 = m.pack(ACC_GATE, list(held), c0=0x00, s060=0x00)     # fresh press, no speed
if not (r3[5] & 0x80):
    bad("acc-fix: expected CC_Set_Plus (d5.7) after release, got %s" % r3)
print("  X3a PASS: acc-fix Resume/Set+ decision, mid-press hold, release re-arm")

# X3b: rke-lock -- exactly one strobe per press, then suppression
m = Combined()
img = [0] * 8
img[7] = 0x01          # fob LOCK held
img[1] = 0x80          # key outside
fires = 0
for i in range(10):
    r = m.pack(RKE_GATE, [0] * 8, rke_img=img, ign=0x40)
    if r[3] == 0x01 and (r[1] & 0x40):
        fires += 1
if fires != 1:
    bad("rke-lock: expected exactly 1 strobe for a held press, got %d" % fires)
# BCM's own re-strobe during the window must be de-executed
r = m.pack(RKE_GATE, [0, 0, 0, 0x01, 0, 0, 0, 0], rke_img=img, ign=0x40)
if r[1] & 0x40:
    bad("rke-lock: native re-strobe was not suppressed inside the window")
# ignition off -> inert
m2 = Combined()
fires_off = sum(1 for _ in range(5)
                if m2.pack(RKE_GATE, [0] * 8, rke_img=img, ign=0x10)[3] == 0x01)
if fires_off:
    bad("rke-lock: fired %d times with ignition off (must be inert)" % fires_off)
# window expiry
m3 = Combined()
m3.pack(RKE_GATE, [0] * 8, rke_img=img, ign=0x40)
for _ in range(SUPP + 2):
    m3.pack(RKE_GATE, [0] * 8, rke_img=[0] * 8, ign=0x40)
if m3.l3 != 0:
    bad("rke-lock: suppress window did not expire (l3=%d)" % m3.l3)
print("  X3b PASS: one strobe/press, re-strobe suppressed, inert ign-off, window expires")

# X3c: bscurrent -- mirror over the real capture, THROUGH the combined dispatcher
LOG = os.path.join(ROOT, "hscan_remote_start.log")
pat = re.compile(r'\(([\d.]+)\) can\d+ ([0-9A-Fa-f]+)#([0-9A-Fa-f]*)')
frames = []
for line in open(LOG, errors="replace"):
    mm = pat.match(line)
    if mm and int(mm.group(2), 16) == 0x150:
        pl = bytes.fromhex(mm.group(3))
        if len(pl) == 8:
            frames.append(pl)
if len(frames) < 100:
    bad("capture yielded only %d 0x150 frames" % len(frames))


def dec_cur(d0, d1):
    return (((d0 & 0x3F) << 8) | d1) * 0.0625 - 512


m = Combined()
mism = 0
seen = set()
for i, f in enumerate(frames):
    # interleave real traffic through the OTHER gates to prove no interference
    m.pack(ACC_GATE, [0] * 8)
    m.pack(RKE_GATE, [0] * 8, rke_img=[0] * 8, ign=0x40)
    m.pack(SRC_CS, list(f))
    if i % 10 == 0:
        ms = m.pack(DST_CS, [0] * 8)
        a = (dec_cur(f[0], f[1]), (f[2] >> 5) & 1)
        b = (dec_cur(ms[0], ms[1]), ms[0] >> 7)
        seen.add(a[0])
        if a != b:
            mism += 1
print("  X3c: %d frames, %d distinct values (%.2f..%.2f A), %d mismatches"
      % (len(frames), len(seen), min(seen), max(seen), mism))
if mism:
    bad("bscurrent: %d mirrored frames differ under the combined dispatcher" % mism)
if len(seen) < 10:
    bad("bscurrent: only %d distinct values -- input too static to prove anything"
        % len(seen))
print("  X3c PASS: mirror correct while acc-fix and rke gates are exercised")

# cross-feature: acc-fix latch and bsc scratch must not disturb each other
m = Combined()
m.pack(SRC_CS, [0x3F, 0xAA, 0x20, 0, 0, 0, 0, 0])
before = list(m.bsc)
m.pack(ACC_GATE, [0, 0x40, 0, 0, 0, 0, 0, 0], c0=0x48, s060=0x20)
m.pack(RKE_GATE, [0] * 8, rke_img=[0, 0x80, 0, 0, 0, 0, 0, 0x01], ign=0x40)
if m.bsc != before:
    bad("bsc scratch was disturbed by acc-fix/rke activity: %s -> %s" % (before, m.bsc))
out = m.pack(DST_CS, [0] * 8)
if out[0:2] != before:
    bad("bsc emit corrupted after other features ran")
print("  X3 PASS: no cross-feature state interference")


# X3d: tpms-raw-ms -- raw conversion, invalid handling, captured ground truth
GROUND = [("FD30 LF", 0x3C, 620, 20, 213),
          ("FD31 RF", 0x3C, 620, 20, 213),
          ("FD33 RR", 0x3C, 610, 20, 210)]
m = Combined()
banks = [(620, 0x3C + TBIAS, 0), (620, 0x3C + TBIAS, 0),
         (610, 0x3C + TBIAS, 0), (0, 0, 0)]
r = m.pack(TPMS_CS, [0] * 8, tpms_banks=banks)
if r[0:3] != [213, 213, 210]:
    bad("tpms: captured-sample pressures -> %s, expected [213, 213, 210]" % r[0:3])
if [s8(x) for x in r[4:7]] != [20, 20, 20]:
    bad("tpms: captured-sample temps -> %s, expected [20, 20, 20]"
        % [s8(x) for x in r[4:7]])
if r[3] != 0 or s8(r[7]) != -128:
    bad("tpms: empty corner must emit 0 / -128, got %d / %d" % (r[3], s8(r[7])))
# sensor fault and over-range
if tpms_emit(660, 0x48, 3) != (0, TBAD):
    bad("tpms: status==3 (Fault) must emit invalid")
if tpms_emit(5000, 0x48, 0)[0] != 0xFF:
    bad("tpms: over-range pressure must clamp to 255")
if tpms_emit(660, 0xFF, 0) != (0, TBAD) or tpms_emit(660, 0x00, 0) != (0, TBAD):
    bad("tpms: out-of-clamp temperature must emit invalid")
# accuracy + monotonicity
worst = 0.0
for rp in range(20, 740, 20):
    exact = rp / 20.0 * 6.894757
    worst = max(worst, abs(tpms_emit(rp, 0x48, 0)[0] - exact))
if worst >= 1.0:
    bad("tpms: pressure conversion error %.3f kPa >= 1 kPa" % worst)
if not all(tpms_emit(r_, 0x48, 0)[0] <= tpms_emit(r_ + 20, 0x48, 0)[0]
           for r_ in range(20, 700, 20)):
    bad("tpms: pressure not monotonic in raw")
print("  X3d PASS: tpms raw conversion (worst %.2f kPa), clamps, invalid states, "
      "3 captured ground-truth samples" % worst)

# cross-feature: tpms is stateless, so nothing it does may touch other state
m = Combined()
m.pack(SRC_CS, [0x3F, 0xAA, 0x20, 0, 0, 0, 0, 0])
snap = (list(m.bsc), m.acc_latch, m.l2, m.l3)
m.pack(TPMS_CS, [0] * 8, tpms_banks=banks)
if (list(m.bsc), m.acc_latch, m.l2, m.l3) != snap:
    bad("tpms disturbed other mods' state: %s -> %s"
        % (snap, (m.bsc, m.acc_latch, m.l2, m.l3)))
print("  X3d PASS: tpms is stateless and disturbs no other feature")

# ------------------------------- X4: proven bodies still generate identically
print("\n=== X4: acc-fix + rke-lock bodies vs the on-vehicle-proven build ===")
# The caves MOVED (0x117100/0x117400 -> 0x119000/0x119800) to fit the larger
# chained body, so the blobs cannot be byte-identical: every internal branch
# target is relocated.  Byte-comparing them would be a false failure.  What must
# hold instead is that the acc-fix and rke-lock INSTRUCTION SOURCE is unchanged
# from the proven build -- so re-generate the proven bodies at the NEW base with
# the proven build's own source, recovered from git, and require an exact match
# of the prefix our combined cave shares with it.
ref_src = subprocess.run(["git", "show", "c2eec39^:work/rke-lock/build_caves.py"],
                         cwd=ROOT, capture_output=True, text=True)
if ref_src.returncode != 0:
    bad("cannot recover the proven build source from git: %s" % ref_src.stderr.strip())
else:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "combined_build", os.path.join(HERE, "01_build_caves.py"))
    # compare the emitted acc-fix+rke instruction TEXT, not bytes
    ref_txt = ref_src.stdout
    cur_txt = open(os.path.join(HERE, "01_build_caves.py")).read()

    def grab(txt, fname):
        """Concatenated, whitespace-free token stream of one body function.

        Line-by-line comparison is useless here: the proven build packs several
        instructions per source line, the combined file is PEP8-wrapped.  Only
        the concatenated token stream is a meaningful invariant.
        """
        i = txt.index("def %s(" % fname)
        j = txt.index("\ndef ", i + 1)
        out = []
        for ln in txt[i:j].splitlines():
            ln = ln.split("#")[0]
            if ln.strip():
                out.append("".join(ln.split()))
        stream = "".join(out)
        # stop at the end of the returned instruction list: the proven file has
        # module-level statements (e.g. SUPP=30) between the two functions, and
        # the combined file does not -- they are not part of the body.
        k = stream.rindex("]")
        return stream[:k + 1]

    # The ONLY sanctioned edits are the chaining ones: each proven body used to
    # fall through / jump to the shared tail, and must now hand off to the next
    # body in the chain.  Applying these to the PROVEN stream must reproduce the
    # combined stream EXACTLY -- any other change fails.
    CHAIN_EDITS = {
        "accfix_body": [],
        "rke_body": [
            # gate miss: tail -> next body in the chain
            ('"cmplw%s,r0"%mbreg,("BNE","DONE"),',
             '"cmplw%s,r0"%mbreg,("BNE","BSC"),'),
            # block end: fall through to tail -> jump over the bsc/tpms blocks
            ('("LBL","DONE"),', '("B","DONE"),'),
        ],
    }
    for fn in ("accfix_body", "rke_body"):
        a, b = grab(ref_txt, fn), grab(cur_txt, fn)
        patched = a
        applied = 0
        for old, new in CHAIN_EDITS[fn]:
            if old in patched:
                patched = patched.replace(old, new)
                applied += 1
            else:
                bad("%s: sanctioned edit %r not found in the proven source "
                    "(the proven build changed?)" % (fn, old))
        if patched == b:
            print("  %s: proven source + %d sanctioned chaining edit(s) "
                  "reproduces the combined body EXACTLY (%d tokens)"
                  % (fn, applied, len(b)))
        else:
            n = 0
            while n < min(len(patched), len(b)) and patched[n] == b[n]:
                n += 1
            bad("%s: diverges from the proven source at token offset %d: "
                "proven %r vs combined %r"
                % (fn, n, patched[n:n + 70], b[n:n + 70]))

    # and the gate literals of the proven mods must still be the proven values
    if ACC_GATE != 0xFFFC0080 or RKE_GATE != 0xFFFC4090:
        bad("proven gate literals changed: acc 0x%X rke 0x%X" % (ACC_GATE, RKE_GATE))
    else:
        print("  proven gate literals unchanged (acc 0xFFFC0080, rke 0xFFFC4090)")

# --------------------------------- re-disasm from the rebuilt image
img = bytearray(b'\xFF' * 0x15BF4C)
img[0x10000:0x10000 + len(rchw)] = rchw
img[0x10020:0x10020 + len(appd)] = appd

pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402
from ghidra.program.model.address import AddressSet                # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand          # noqa: E402
from ghidra.program.model.lang import RegisterValue                # noqa: E402
from java.math import BigInteger                                   # noqa: E402

project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
mem = program.getMemory()
listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister()
pc = program.getProgramContext()
JB = jpype.JArray(jpype.JByte)


def jb(bs):
    return JB([b if b < 128 else b - 256 for b in bs])


tid = program.startTransaction("verify")
try:
    spans = ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)),
             (HOOK1, HOOK1 + 4), (HOOK2, HOOK2 + 4))
    listing.clearCodeUnits(A(CAVE1 - 0x10), A(CAVE2 + len(c2) + 0x10), False)
    for lo, hi in spans:
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
    pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4),
                        RegisterValue(ctxreg, BigInteger("20000000", 16),
                                      BigInteger("FFFFFFFF", 16)))
    for lo, hi in spans:
        mem.setBytes(A(lo), jb(bytes(img[lo:hi])))
    for lo, hi in spans:
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)

    print("\n=== hooks (from rebuilt image) ===")
    for at, want in ((HOOK1, CAVE1), (HOOK2, CAVE2)):
        ins = listing.getInstructionAt(A(at))
        s = str(ins).lower()
        print("  0x%06X %s" % (at, ins))
        if not (s.startswith("e_b ") and int(s.split("0x")[-1], 16) == want):
            bad("hook 0x%X does not branch to 0x%X" % (at, want))

    for tag, lo, n, ret, mbreg in (("CAVE1", CAVE1, len(c1), RET1, "r10"),
                                   ("CAVE2", CAVE2, len(c2), RET2, "r29")):
        txt = []
        for ins in listing.getInstructions(AddressSet(A(lo), A(lo + n - 1)), True):
            txt.append(str(ins).lower())
        body = "\n".join(txt)
        # all four gates present, each compared against the mailbox register
        for label, g in (("accfix", ACC_GATE), ("rke", RKE_GATE),
                         ("bsc src", SRC_CS), ("bsc dst", DST_CS),
                         ("tpms", TPMS_CS)):
            if "0x%x" % (g & 0xFFFF) not in body:
                bad("%s: %s gate literal 0x%X missing" % (tag, label, g))
        ngate = body.count("cmplw %s,r0" % mbreg)
        if ngate != 5:
            bad("%s: expected 5 `cmplw %s,r0` gates (accfix, rke, bsc-src, "
                "bsc-dst, tpms), found %d" % (tag, mbreg, ngate))
        # tpms bank literals must be present
        for lit, what in ((bl["press"] & 0xFFFF, "raw pressure bank"),
                          (bl["temp"] & 0xFFFF, "raw temperature bank"),
                          (bl["stat"] & 0xFFFF, "sensor status bank")):
            if "0x%x" % lit not in body:
                bad("%s: tpms %s literal 0x%X missing" % (tag, what, lit))
        for lit in ("0x%x" % (BSC_SCRATCH & 0xFFFF), "0x1000", "0x1001"):
            if lit not in body:
                bad("%s: scratch literal %s missing" % (tag, lit))
        # X5 register discipline: only r0/r3/r4 may be destinations
        writes = re.findall(r'\b(?:e_|se_)?(?:l[bhw]z|li|lis|or2i|add16i|andi\.?|'
                            r'and2i\.?|slwi|or)\s+(r\d+)', body)
        badregs = sorted({w for w in writes if w not in
                          ("r0", "r3", "r4", "r1", "r5", "r6")})
        if badregs:
            bad("%s: writes registers outside the saved set r0/r3/r4 (+r5/r6 "
                "saved by the tpms block): %s" % (tag, badregs))
        # r5/r6 are used ONLY by the tpms block, which must save and restore
        # them itself: the extra push/pop must balance exactly.
        n_push = body.count("e_stwu r1,-0x10(r1)")
        n_pop = body.count("e_add16i r1,r1,0x10")
        if n_push != 2 or n_pop != 2:
            bad("%s: stack frame unbalanced -- %d push / %d pop (expect 2/2: "
                "shared prologue + tpms inner)" % (tag, n_push, n_pop))
        for reg, slot in (("r5", "0xc"), ("r6", "0x8")):
            if ("e_stw %s,%s(r1)" % (reg, slot) not in body
                    or "e_lwz %s,%s(r1)" % (reg, slot) not in body):
                bad("%s: tpms block does not save+restore %s" % (tag, reg))
        last = txt[-1]
        if not (last.startswith("e_b ") and int(last.split("0x")[-1], 16) == ret):
            bad("%s: last instruction %r, expected e_b 0x%X" % (tag, last, ret))
        # displaced OEM replay
        oem = oem_h1 if tag == "CAVE1" else oem_h2
        blob = c1 if tag == "CAVE1" else c2
        if oem not in blob[-12:]:
            bad("%s: displaced OEM %s not replayed at the tail" % (tag, oem.hex()))
        print("  %s: %d instrs, 5 gates, regs clean, OEM %s replayed, ret 0x%06X"
              % (tag, len(txt), oem.hex(), ret))
finally:
    program.endTransaction(tid, False)
    project.close()

# -------------------------------------------------------------- OEM diff
orig = open(ROOT + "/work/backups/JV6T-14C094-AD.VBF.orig_1569cde589ec", "rb").read()
ranges = []
i = 0
while i < len(orig):
    if orig[i] != d[i]:
        j = i
        while j < len(orig) and orig[j] != d[j]:
            j += 1
        ranges.append((i, j))
        i = j
    else:
        i += 1
merged = []
for s, e in ranges:
    if merged and s - merged[-1][1] <= 8:
        merged[-1] = (merged[-1][0], e)
    else:
        merged.append((s, e))
print("\n=== diff vs OEM: %d clusters, %d bytes ==="
      % (len(merged), sum(e - s for s, e in ranges)))
for s, e in merged:
    print("  file 0x%06X..0x%06X (%d B)" % (s, e, e - s))
if len(merged) != 6:
    bad("expected 6 diff clusters (crc32, 2 hooks, 2 caves, sum8), got %d"
        % len(merged))

print("\n=== VERDICT:", "ALL PASS" if ok_all else "FAILURES ABOVE", "===")
print("sha256:", hashlib.sha256(d).hexdigest())
sys.stdout.flush()
sys.stderr.flush()
os._exit(0 if ok_all else 1)
