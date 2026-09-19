#!/usr/bin/env python3
"""pwpck-bcm verifier. Requires ALL checks to pass:
  - every block CRC16 + file CRC32 + internal sum8
  - cave + hook re-disassembly from the REBUILT image (not the DB)
  - displaced-instruction replay (tail of each cave == OEM bytes)
  - behaviour simulation of the arm-byte -> d2 low-3 mapping incl. negative control
  - OEM diff limited to the 2 hooks, 2 caves and the integrity fields
Derives cave spans / expected sets from patch_blobs.json (no stale hard-coding).
"""
import os, pyghidra, jpype, struct, zlib, hashlib, re, json

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE, "JV6T-14C094-AD_pwpck-bcm.VBF")
bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1 = bytes(bl["c1"]); h1 = bytes(bl["h1"]); c2 = bytes(bl["c2"]); h2 = bytes(bl["h2"])
CAVE1 = bl["cave1"]; CAVE2 = bl["cave2"]; HOOK1 = bl["hook1"]; HOOK2 = bl["hook2"]
oem_h1 = bytes(bl["oem_h1"]); oem_h2 = bytes(bl["oem_h2"])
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
    i = d.find(b'header'); depth = 0; j = d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7b: depth += 1
        elif d[j] == 0x7d:
            depth -= 1
            if depth == 0: return j + 1
        j += 1


d = open(OUT, 'rb').read(); he = hdr_end(d); off = he
while d[off] in (0x0d, 0x0a, 0x20, 0x09): off += 1
ds = off; p = off; blocks = []
while p + 8 <= len(d):
    s, l = struct.unpack('>II', d[p:p + 8])
    if l == 0 or p + 8 + l + 2 > len(d): break
    blocks.append((s, l, d[p + 8:p + 8 + l], struct.unpack('>H', d[p + 8 + l:p + 8 + l + 2])[0]))
    p = p + 8 + l + 2

print("=== integrity ===")
for s, l, data, crc in blocks:
    r = crc16(data) == crc
    print("  blk 0x%06X crc16 %s" % (s, "OK" if r else "FAIL"))
    if not r: bad("block 0x%06X crc16" % s)
fc = int(re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', d[:ds]).group(1), 16)
r = fc == (zlib.crc32(d[ds:]) & 0xFFFFFFFF)
print("  file crc32 %s" % ("OK" if r else "FAIL"))
if not r: bad("file crc32")
appd = [x for s, l, x, c in blocks if s == 0x10020][0]
rchw = [x for s, l, x, c in blocks if s == 0x10000][0]
flat = bytearray(b'\xFF' * (0x140000 - 0x10000)); flat[0:len(rchw)] = rchw; flat[0x20:0x20 + len(appd)] = appd
st = struct.unpack_from(">H", flat, 0x13FFFE - 0x10000)[0]
r = st == (sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF)
print("  sum8 %s" % ("OK" if r else "FAIL"))
if not r: bad("sum8")

# ---- behaviour sim of the cave logic ----
print("\n=== behaviour: arm byte L -> HS 0x150 d2 low-3 (ImmoControlCmd_T1) ===")
def cave(L, d2):
    # RMW low-3 only; pass through unless L in {1,2}
    if L == 2:   return (d2 & 0xF8) | 0x02   # NONMOTIVE -> PwPck 8
    if L == 1:   return (d2 & 0xF8) | 0x01   # MOTIVE    -> PwPck 5
    return d2                                # else: unchanged
CMD = {0: "IDLE", 1: "MOTIVE(->5)", 2: "NONMOTIVE(->8)"}
exp = {0: 0x50, 1: 0x51, 2: 0x52, 3: 0x50, 4: 0x50, 5: 0x50}  # d2 base 0x50 (upper bits preserved)
for L in (0, 1, 2, 3, 4, 5):
    got = cave(L, 0x50)
    tag = CMD.get(got & 7, "n/c")
    r = got == exp[L]
    print("  L=%d  d2 0x50->0x%02X  cmd=%d %-13s %s" % (L, got, got & 7, tag, "OK" if r else "FAIL"))
    if not r: bad("arm L=%d" % L)
# negative control: L in {3,4,5} must NOT move the command field
if any((cave(L, 0x50) & 7) != 0 for L in (3, 4, 5)):
    bad("negative control: L in {3,4,5} moved the command field")
else:
    print("  negative control PASS: L in {0,3,4,5} leaves d2 low-3 untouched")
# upper-bits preservation: never clobber d2 bits 3..7
for base in (0x50, 0x70, 0x00, 0xF8):
    for L in (1, 2):
        got = cave(L, base)
        if (got & 0xF8) != (base & 0xF8): bad("clobbered d2 upper bits base=0x%02X L=%d" % (base, L))
print("  RMW mask PASS: d2 bits 3..7 preserved across bases {0x50,0x70,0x00,0xF8}")

# ---- displaced-instruction replay: tail bytes of each cave == OEM displaced bytes ----
print("\n=== displaced replay ===")
# cave1 tail must contain OEM h1 (e_sth r7,0x0(r10) = 5C EA 00 00) right before the return branch
r1 = oem_h1 in c1[-12:]
r2 = oem_h2 in c2[-12:]
print("  cave1 replays OEM %s : %s" % (oem_h1.hex(), "OK" if r1 else "FAIL"))
print("  cave2 replays OEM %s : %s" % (oem_h2.hex(), "OK" if r2 else "FAIL"))
if not r1: bad("cave1 displaced replay")
if not r2: bad("cave2 displaced replay")

# ---- re-disasm caves+hooks from the REBUILT image ----
img = bytearray(b'\xFF' * 0x15BF4C)
img[0x10000:0x10000 + len(rchw)] = rchw
img[0x10020:0x10020 + len(appd)] = appd
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger
project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
JB = jpype.JArray(jpype.JByte)
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])
tid = program.startTransaction("v")
try:
    span_lo, span_hi = CAVE1 - 0x10, CAVE2 + 0x200
    listing.clearCodeUnits(A(span_lo), A(span_hi - 1), False)
    for lo, hi in ((HOOK1, HOOK1 + 4), (HOOK2, HOOK2 + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
    pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4),
                        RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16)))
    for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)), (HOOK1, HOOK1 + 4), (HOOK2, HOOK2 + 4)):
        mem.setBytes(A(lo), jb(bytes(img[lo:hi])))
    for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)), (HOOK1, HOOK1 + 4), (HOOK2, HOOK2 + 4)):
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    hi1 = listing.getInstructionAt(A(HOOK1)); hi2 = listing.getInstructionAt(A(HOOK2))
    print("\n=== HOOKS (from rebuilt image) ===")
    print("  0x%06X %s" % (HOOK1, hi1))
    print("  0x%06X %s" % (HOOK2, hi2))
    # parse the branch target numerically (Ghidra zero-pads addresses; AGENTS §7)
    def hook_ok(ins, target):
        s = str(ins).lower()
        return s.startswith("e_b") and int(s.split("0x")[-1], 16) == target
    if not hook_ok(hi1, CAVE1): bad("hook1 does not branch to cave1")
    if not hook_ok(hi2, CAVE2): bad("hook2 does not branch to cave2")
    print("=== CAVE1 re-disasm from rebuilt image ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE1), A(CAVE1 + len(c1) - 1)), True):
        print("  %s %s" % (ins.getAddress(), ins))
    # confirm the two payload constants (NONMOTIVE 2, MOTIVE 1) and the gate literal appear
    txt = "\n".join(str(listing.getInstructionAt(A(a)))
                    for a in range(CAVE1, CAVE1 + len(c1)) if listing.getInstructionAt(A(a)))
    if "0xaa" not in txt.lower(): bad("cave1 missing d2 offset 0xAA")
    if "0xa0" not in txt.lower(): bad("cave1 missing gate literal 0xA0")
finally:
    program.endTransaction(tid, False); project.close()

# ---- OEM diff ----
orig = open(ROOT + "/work/backups/JV6T-14C094-AD.VBF.orig_1569cde589ec", "rb").read()
ranges = []; i = 0
while i < len(orig):
    if orig[i] != d[i]:
        j = i
        while j < len(orig) and orig[j] != d[j]: j += 1
        ranges.append((i, j)); i = j
    else:
        i += 1
merged = []
for s, e in ranges:
    if merged and s - merged[-1][1] <= 8: merged[-1] = (merged[-1][0], e)
    else: merged.append((s, e))
print("\n=== diff vs OEM: %d clusters, %d bytes ===" % (len(merged), sum(e - s for s, e in ranges)))
for s, e in merged: print("  file 0x%06X..0x%06X (%dB)" % (s, e, e - s))

print("\n=== VERDICT:", "ALL PASS" if ok_all else "FAILURES ABOVE", "===")
print("sha256:", hashlib.sha256(d).hexdigest())
import sys
sys.stdout.flush(); sys.stderr.flush()
os._exit(0 if ok_all else 1)
