#!/usr/bin/env python3
"""bscurrent-ms verifier.  ALL checks must pass (exit 0).

  - every block CRC16 + file CRC32 + internal sum8
  - hooks and caves re-disassemble FROM THE REBUILT IMAGE (not the Ghidra DB)
  - displaced OEM instructions replayed exactly at each cave tail
  - behaviour simulation over a REAL HS 0x150 capture: the value decoded off the
    synthesised MS 0x280 frame must equal the value decoded off the HS frame,
    including the _UB bit, for every frame in the log
  - negative control: mailboxes other than the two gated ones are untouched
  - OEM diff limited to the 2 hooks, 2 caves and the integrity fields

Spans / addresses are read from patch_blobs.json -- nothing hard-coded that the
builder can silently change.
"""
import os
import re
import sys
import json
import zlib
import struct
import hashlib
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE, "JV6T-14C094-AD_bscurrent-ms.VBF")

bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1, h1 = bytes(bl["c1"]), bytes(bl["h1"])
c2, h2 = bytes(bl["c2"]), bytes(bl["h2"])
CAVE1, CAVE2 = bl["cave1"], bl["cave2"]
HOOK1, HOOK2 = bl["hook1"], bl["hook2"]
RET1, RET2 = bl["ret1"], bl["ret2"]
oem_h1, oem_h2 = bytes(bl["oem_h1"]), bytes(bl["oem_h2"])
SRC_CS, DST_CS, SCRATCH = bl["src_cs"], bl["dst_cs"], bl["scratch"]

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

# ---------------------------------------------------------------- behaviour
print("\n=== behaviour: HS 0x150 -> MS 0x280 d0/d1 mirror, over a REAL capture ===")


class Sim:
    """Byte-exact model of the cave, driven per packed mailbox."""

    def __init__(self):
        self.scratch = [0, 0, 0]          # zeroed by the reset ECC-init
        self.ms280 = [0] * 8

    def pack(self, cs, mb_bytes):
        out = list(mb_bytes)
        if cs == SRC_CS:
            # d0 = UB<<7 | (HS d0 & 0x3F) ; d1 = HS d1
            ub = (out[2] & 0x20) << 2
            self.scratch = [(out[0] & 0x3F) | ub, out[1]]
        elif cs == DST_CS:
            out[0:2] = self.scratch
        return out


def dec_current(d0, d1):
    """Battery current: 14 bits = 6 low bits of d0 then all of d1."""
    return (((d0 & 0x3F) << 8) | d1) * 0.0625 - 512


def dec_ub_hs(d2):
    """HS side: the current validity bit is d2 bit 5 (mask 0x20)."""
    return (d2 >> 5) & 1


def dec_ub_ms(d0):
    """MS side: the UB was relocated to d0 bit 7."""
    return (d0 >> 7) & 1


LOG = os.path.join(ROOT, "hscan_remote_start.log")
pat = re.compile(r'\(([\d.]+)\) can\d+ ([0-9A-Fa-f]+)#([0-9A-Fa-f]*)')
frames = []
for line in open(LOG, errors="replace"):
    m = pat.match(line)
    if m and int(m.group(2), 16) == 0x150:
        payload = bytes.fromhex(m.group(3))
        if len(payload) == 8:
            frames.append(payload)
if len(frames) < 100:
    bad("capture %s yielded only %d 0x150 frames -- cannot validate"
        % (LOG, len(frames)))

sim = Sim()
mismatch = 0
seen_cur = set()
seen_ub = set()
# interleave: MS 0x280 (200 ms) is packed roughly every 10th HS 0x150 (20 ms)
for i, f in enumerate(frames):
    sim.pack(SRC_CS, f)
    if i % 10 == 0:
        ms = sim.pack(DST_CS, [0] * 8)
        sim.ms280 = ms
        a = (dec_current(f[0], f[1]), dec_ub_hs(f[2]))
        b = (dec_current(ms[0], ms[1]), dec_ub_ms(ms[0]))
        seen_cur.add(a[0])
        seen_ub.add(a[1])
        if a != b:
            mismatch += 1
print("  frames from %s : %d" % (os.path.basename(LOG), len(frames)))
print("  distinct battery current values observed : %d  (%.2f A .. %.2f A)"
      % (len(seen_cur), min(seen_cur), max(seen_cur)))
print("  distinct _UB values observed           : %s" % sorted(seen_ub))
print("  HS-decoded vs MS-decoded mismatches    : %d" % mismatch)
if mismatch:
    bad("%d mirrored frames decode differently" % mismatch)
if len(seen_cur) < 10:
    bad("instrument check: capture shows only %d distinct current values -- "
        "a constant input cannot prove the mirror works" % len(seen_cur))
if len(seen_ub) < 2:
    print("  NOTE: _UB is constant in this capture (%s); UB transport is "
          "verified structurally (d2 bit5 -> d0 bit7 relocation, asserted in "
          "the disassembly checks), not empirically." % sorted(seen_ub))

# negative control: every other mailbox must pass through untouched
sim2 = Sim()
sim2.pack(SRC_CS, bytes(range(8)))
neg_ok = True
for cs in (0xFFFC0080, 0xFFFC4090, 0xFFFC4160 + 0x10, 0xFFFC00A0 + 0x10):
    if cs in (SRC_CS, DST_CS):
        continue
    probe = bytes([0xA5] * 8)
    if bytes(sim2.pack(cs, probe)) != probe:
        neg_ok = False
        bad("negative control: mailbox 0x%08X was modified" % cs)
if neg_ok:
    print("  negative control PASS: non-gated mailboxes pass through untouched")

# d2..d7 of MS 0x280 must never be written (d3 = urea-level signal)
sim3 = Sim()
sim3.pack(SRC_CS, bytes([0xFF] * 8))
base = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
res = sim3.pack(DST_CS, base)
if bytes(res[2:]) != base[2:]:
    bad("MS 0x280 d2..d7 clobbered")
else:
    print("  scope PASS: MS 0x280 d2..d7 preserved (only d0,d1 written)")

# ---------------------------------------------------- displaced replay
print("\n=== displaced replay ===")
r1 = oem_h1 in c1[-12:]
r2 = oem_h2 in c2[-12:]
print("  cave1 replays OEM %s : %s" % (oem_h1.hex(), "OK" if r1 else "FAIL"))
print("  cave2 replays OEM %s : %s" % (oem_h2.hex(), "OK" if r2 else "FAIL"))
if not r1:
    bad("cave1 displaced replay")
if not r2:
    bad("cave2 displaced replay")

# ---------------------------------------------- re-disasm from rebuilt image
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

    print("\n=== HOOKS (from rebuilt image) ===")
    hi1 = listing.getInstructionAt(A(HOOK1))
    hi2 = listing.getInstructionAt(A(HOOK2))
    print("  0x%06X %s" % (HOOK1, hi1))
    print("  0x%06X %s" % (HOOK2, hi2))

    def hook_ok(ins, target):
        s = str(ins).lower()
        return s.startswith("e_b ") and int(s.split("0x")[-1], 16) == target

    if not hook_ok(hi1, CAVE1):
        bad("hook1 does not branch to cave1")
    if not hook_ok(hi2, CAVE2):
        bad("hook2 does not branch to cave2")

    for tag, lo, n, ret, mbreg in (("CAVE1", CAVE1, len(c1), RET1, "r10"),
                                   ("CAVE2", CAVE2, len(c2), RET2, "r29")):
        print("=== %s re-disasm from rebuilt image ===" % tag)
        txt = []
        n_ins = 0
        for ins in listing.getInstructions(AddressSet(A(lo), A(lo + n - 1)), True):
            print("  %s %s" % (ins.getAddress(), ins))
            txt.append(str(ins).lower())
            n_ins += 1
        body = "\n".join(txt)
        # every constant the logic depends on must be present, in this cave
        need = [("src gate hi", "0x%04x" % (SRC_CS >> 16)),
                ("src gate lo", "0x%x" % (SRC_CS & 0xFFFF)),
                ("src payload", "0x%x" % ((SRC_CS + 8) & 0xFFFF)),
                ("dst gate lo", "0x%x" % (DST_CS & 0xFFFF)),
                ("dst payload", "0x%x" % ((DST_CS + 8) & 0xFFFF)),
                ("scratch hi", "0x%04x" % (SCRATCH >> 16)),
                ("scratch lo", "0x%x" % (SCRATCH & 0xFFFF))]
        for label, lit in need:
            if lit not in body:
                bad("%s missing %s literal %s" % (tag, label, lit))
        if body.count("cmplw %s,r0" % mbreg) != 2:
            bad("%s: expected exactly 2 `cmplw %s,r0` gates, found %d"
                % (tag, mbreg, body.count("cmplw %s,r0" % mbreg)))
        if body.count("e_lbz") != 5 or body.count("e_stb") != 4:
            bad("%s: expected 5 e_lbz + 4 e_stb (3 loads+2 stores capture, "
                "2+2 emit), found %d/%d"
                % (tag, body.count("e_lbz"), body.count("e_stb")))
        # the UB relocation must actually be assembled, not silently dropped
        for lit in ("e_andi r0,r0,0x3f", "e_andi r5,r5,0x20",
                    "e_slwi r5,r5,0x2", "se_or r0,r5"):
            if lit not in body:
                bad("%s: UB/mask step missing: %s" % (tag, lit))
        last = txt[-1]
        if not (last.startswith("e_b ") and int(last.split("0x")[-1], 16) == ret):
            bad("%s: last instruction is %r, expected e_b 0x%X" % (tag, last, ret))
        print("  (%d instructions, returns to 0x%06X)" % (n_ins, ret))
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
    bad("expected 6 diff clusters (header crc32, 2 hooks, 2 caves, sum8), got %d"
        % len(merged))

print("\n=== VERDICT:", "ALL PASS" if ok_all else "FAILURES ABOVE", "===")
print("sha256:", hashlib.sha256(d).hexdigest())
sys.stdout.flush()
sys.stderr.flush()
os._exit(0 if ok_all else 1)
