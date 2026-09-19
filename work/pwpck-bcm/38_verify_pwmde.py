#!/usr/bin/env python3
"""Verify pwmde-bench VBF: integrity, OEM diff = expected clusters, re-disasm combined
caves from rebuilt image; confirm BOTH the 0x150 suppress (gate 0xA0, d2 0xAA, cmp 6,
mask 0xF8, arm 0x1061) AND the 0x0C8 hold (gate 0x90, byte5 0x9D, |0x38, arm 0x1062)."""
import os, pyghidra, jpype, struct, zlib, hashlib, re, json, sys
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE, "JV6T-14C094-AD_pwmde-bench.VBF")
PEEK = json.load(open(ROOT + "/work/peek/peek_blobs.json"))
RS = json.load(open(ROOT + "/work/rs-trigger/rs_blobs.json"))
PIN = json.load(open(HERE + "/pin124_blobs.json"))
CMB = json.load(open(HERE + "/combined_supp_pwmde_blobs.json"))
ok = True
def bad(m):
    global ok; ok = False; print("  FAIL:", m)
def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8): c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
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
ds = off; p = off; blocks = []; appoff = None
while p + 8 <= len(d):
    s, l = struct.unpack('>II', d[p:p + 8])
    if l == 0 or p + 8 + l + 2 > len(d): break
    if s == 0x10020: appoff = p + 8
    blocks.append((s, l, d[p + 8:p + 8 + l], struct.unpack('>H', d[p + 8 + l:p + 8 + l + 2])[0]))
    p = p + 8 + l + 2
print("=== integrity ===")
for s, l, data, crc in blocks:
    r = crc16(data) == crc; print("  blk 0x%06X crc16 %s" % (s, "OK" if r else "FAIL"))
    if not r: bad("crc16 0x%06X" % s)
fc = int(re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', d[:ds]).group(1), 16)
r = fc == (zlib.crc32(d[ds:]) & 0xFFFFFFFF); print("  file crc32", "OK" if r else "FAIL")
if not r: bad("crc32")
appd = [x for s, l, x, c in blocks if s == 0x10020][0]; rchw = [x for s, l, x, c in blocks if s == 0x10000][0]
flat = bytearray(b'\xFF' * (0x140000 - 0x10000)); flat[0:len(rchw)] = rchw; flat[0x20:0x20 + len(appd)] = appd
stt = struct.unpack_from(">H", flat, 0x13FFFE - 0x10000)[0]
r = stt == (sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF); print("  sum8", "OK" if r else "FAIL")
if not r: bad("sum8")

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
def mem(f): return f - appoff + 0x10020
expected = {PEEK["hook_addr"]:"peek hook", PEEK["cave_addr"]:"peek cave", RS["peek_tail_addr"]:"chain",
            RS["cave_addr"]:"rs cave", PIN["hook_addr"]:"pin124 hook", PIN["cave_addr"]:"pin124 cave",
            CMB["hook1"]:"combined hook1", CMB["hook2"]:"combined hook2", CMB["cave1"]:"combined cave1",
            CMB["cave2"]:"combined cave2", 0x13FFFE:"sum8"}
print("\n=== diff vs OEM: %d clusters, %d bytes ===" % (len(merged), sum(e - s for s, e in ranges)))
for s, e in merged:
    if s < appoff:
        print("  file 0x%06X..0x%06X (%dB)  header file_checksum" % (s, e, e - s)); continue
    m = mem(s); label = "UNEXPECTED"
    for ea, nm in expected.items():
        if ea <= m < ea + (e - s) + 200: label = nm; break
    print("  file 0x%06X..0x%06X (%dB)  mem 0x%06X  %s" % (s, e, e - s, m, label))
    if label == "UNEXPECTED": bad("unexpected mem 0x%06X" % m)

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
C1, C2 = CMB["cave1"], CMB["cave2"]
tid = program.startTransaction("v")
try:
    listing.clearCodeUnits(A(0x119000), A(C2 + 0x200), False)
    for lo in (CMB["hook1"], CMB["hook2"], PIN["hook_addr"]):
        listing.clearCodeUnits(A(lo), A(lo + 3), False)
    pc.setRegisterValue(A(C1), A(C2 + len(CMB["c2"]) + 4), RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16)))
    for lo, blob in ((C1, CMB["c1"]), (C2, CMB["c2"]), (CMB["hook1"], CMB["h1"]), (CMB["hook2"], CMB["h2"])):
        mem2.setBytes(A(lo), jb(bytes(img[lo:lo + len(blob)])))
    for lo, blob in ((C1, CMB["c1"]), (C2, CMB["c2"]), (CMB["hook1"], CMB["h1"]), (CMB["hook2"], CMB["h2"])):
        DisassembleCommand(A(lo), AddressSet(A(lo), A(lo + len(blob) - 1)), True).applyTo(program)
    for ha, tgt in ((CMB["hook1"], C1), (CMB["hook2"], C2)):
        ins = listing.getInstructionAt(A(ha)); s = str(ins).lower()
        good = s.startswith("e_b") and int(s.split("0x")[-1], 16) == tgt
        print("combined hook 0x%06X -> %s %s" % (ha, ins, "OK" if good else "BAD"))
        if not good: bad("hook 0x%06X" % ha)
    print("\n=== combined cave1 ===")
    txt = []
    for ins in listing.getInstructions(AddressSet(A(C1), A(C1 + len(CMB["c1"]) - 1)), True):
        print("  %s %s" % (ins.getAddress(), ins)); txt.append(str(ins).lower())
    T = "\n".join(txt)
    for need, why in (("0xa0", "0x150 gate"), ("0xaa", "0x150 d2"), ("0x6", "SHUTDOWN cmp"),
                      ("0xf8", "suppress mask"), ("0x1061", "sup_arm"),
                      ("0x90", "0x0C8 gate"), ("0x9d", "0x0C8 byte5"), ("0x38", "Running_Running_2"),
                      ("0x1062", "pwmde_arm"),
                      ("0xb0", "0x17E gate"), ("0xb9", "0x17E byte1"), ("0xc3", "ign keep-mask"),
                      ("0x10", "Ignition Run"), ("0x1063", "ign_arm"),
                      ("0x9a", "0x0C8 byte2 PowerMode"), ("0x1064", "powermode_arm")):
        if need not in T: bad("cave1 missing %s (%s)" % (need, why))
    if "5cea0000" not in "".join("%02x" % b for b in img[C1:C1 + len(CMB["c1"])]): bad("cave1 no displaced replay")
finally:
    program.endTransaction(tid, False); project.close()
print("\n=== VERDICT:", "ALL PASS" if ok else "FAILURES", "===")
print("sha256:", hashlib.sha256(d).hexdigest())
sys.stdout.flush(); sys.stderr.flush()
os._exit(0 if ok else 1)
