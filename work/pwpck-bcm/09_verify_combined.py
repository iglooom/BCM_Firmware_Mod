#!/usr/bin/env python3
"""Verify the combined pwpck+poke VBF: integrity layers + OEM diff is exactly the
expected clusters (pwpck hooks/caves, peek hook/cave, chain, rs cave, sum8, crc32).
Also re-disassemble the two pwpck caves from the rebuilt image to confirm intent.
"""
import os, pyghidra, jpype, struct, zlib, hashlib, re, json, sys
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE, "JV6T-14C094-AD_pwpck-bcm+poke.VBF")
pw = json.load(open(os.path.join(HERE, "patch_blobs.json")))
pk = json.load(open(ROOT + "/work/peek/peek_blobs.json"))
rs = json.load(open(ROOT + "/work/rs-trigger/rs_blobs.json"))
c1 = bytes(pw["c1"]); c2 = bytes(pw["c2"]); CAVE1 = pw["cave1"]; CAVE2 = pw["cave2"]
ok_all = True
def bad(m):
    global ok_all; ok_all = False; print("  FAIL:", m)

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
    r = crc16(data) == crc; print("  blk 0x%06X crc16 %s" % (s, "OK" if r else "FAIL"))
    if not r: bad("blk 0x%06X crc16" % s)
fc = int(re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', d[:ds]).group(1), 16)
r = fc == (zlib.crc32(d[ds:]) & 0xFFFFFFFF); print("  file crc32 %s" % ("OK" if r else "FAIL"))
if not r: bad("file crc32")
appd = [x for s, l, x, c in blocks if s == 0x10020][0]
rchw = [x for s, l, x, c in blocks if s == 0x10000][0]
flat = bytearray(b'\xFF' * (0x140000 - 0x10000)); flat[0:len(rchw)] = rchw; flat[0x20:0x20 + len(appd)] = appd
stt = struct.unpack_from(">H", flat, 0x13FFFE - 0x10000)[0]
r = stt == (sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF); print("  sum8 %s" % ("OK" if r else "FAIL"))
if not r: bad("sum8")

# OEM diff
orig = open(ROOT + "/work/backups/JV6T-14C094-AD.VBF.orig_1569cde589ec", "rb").read()
ranges = []; i = 0
while i < len(orig):
    if orig[i] != d[i]:
        j = i
        while j < len(orig) and orig[j] != d[j]: j += 1
        ranges.append((i, j)); i = j
    else: i += 1
merged = []
for s, e in ranges:
    if merged and s - merged[-1][1] <= 8: merged[-1] = (merged[-1][0], e)
    else: merged.append((s, e))
# map file->mem
dataoff = None
# recompute app dataoff from the parsed blocks
for s, l, data, crc in blocks:
    pass
# find app block dataoff
p = ds; appoff = None
while p + 8 <= len(d):
    s, l = struct.unpack('>II', d[p:p + 8])
    if l == 0 or p + 8 + l + 2 > len(d): break
    if s == 0x10020: appoff = p + 8
    p = p + 8 + l + 2
def mem(f): return f - appoff + 0x10020
expected = {0x117100: "pwpck cave1", 0x117300: "pwpck cave2", 0xFC2C2: "pwpck hook1",
            0xFC440: "pwpck hook2", 0x10B764: "peek hook", 0x118000: "peek cave",
            0x1181B2: "peek->rs chain", 0x119000: "rs/poke cave", 0x13FFFE: "sum8"}
print("\n=== diff vs OEM: %d clusters, %d bytes ===" % (len(merged), sum(e - s for s, e in ranges)))
for s, e in merged:
    if s < appoff:
        label = "header file_checksum" if s < ds + 8 else "?pre-app"
        m = None
    else:
        m = mem(s)
        # nearest expected start <= m
        label = "UNEXPECTED"
        for ea, nm in expected.items():
            if ea <= m < ea + (e - s) + 16:
                label = nm; break
    print("  file 0x%06X..0x%06X (%dB)  mem %s  %s" % (
        s, e, e - s, ("0x%06X" % m) if m else "-", label))
    if s >= appoff and label == "UNEXPECTED": bad("unexpected diff at mem 0x%06X" % m)

# re-disasm pwpck caves from rebuilt image
img = bytearray(b'\xFF' * 0x15BF4C); img[0x10000:0x10000 + len(rchw)] = rchw; img[0x10020:0x10020 + len(appd)] = appd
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
mem2 = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
JB = jpype.JArray(jpype.JByte)
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])
tid = program.startTransaction("v")
try:
    listing.clearCodeUnits(A(CAVE1 - 0x10), A(CAVE2 + 0x200), False)
    for lo in (0xFC2C2, 0xFC440):
        listing.clearCodeUnits(A(lo), A(lo + 3), False)
    pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4),
                        RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16)))
    for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)), (0xFC2C2, 0xFC2C6), (0xFC440, 0xFC444)):
        mem2.setBytes(A(lo), jb(bytes(img[lo:hi])))
    for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)), (0xFC2C2, 0xFC2C6), (0xFC440, 0xFC444)):
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    for ha, tgt in ((0xFC2C2, CAVE1), (0xFC440, CAVE2)):
        ins = listing.getInstructionAt(A(ha)); s = str(ins).lower()
        good = s.startswith("e_b") and int(s.split("0x")[-1], 16) == tgt
        print("hook 0x%06X -> %s %s" % (ha, ins, "OK" if good else "BAD"))
        if not good: bad("hook 0x%06X" % ha)
    txt = "\n".join(str(listing.getInstructionAt(A(a))) for a in range(CAVE1, CAVE1 + len(c1))
                    if listing.getInstructionAt(A(a)))
    if "0xaa" not in txt.lower(): bad("cave1 missing d2 offset 0xAA")
    if "0xa0" not in txt.lower(): bad("cave1 missing gate 0xA0")
finally:
    program.endTransaction(tid, False); project.close()

print("\n=== VERDICT:", "ALL PASS" if ok_all else "FAILURES", "===")
print("sha256:", hashlib.sha256(d).hexdigest())
sys.stdout.flush(); sys.stderr.flush()
os._exit(0 if ok_all else 1)
