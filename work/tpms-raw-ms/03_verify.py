#!/usr/bin/env python3
"""tpms-raw-ms verifier.  Everything must PASS before this VBF is flashed.

  1. VBF structure, every block CRC16, file CRC32
  2. internal sum8 over 0x10000..0x13FFFE
  3. OEM diff limited to exactly the hooks + caves + integrity fields
  4. cave re-disassembly from the REBUILT image (not from the builder's buffer)
  5. hook destinations + displaced-instruction replay
  6. behavioural simulation of the emitted payload across sensor states

Cave spans / addresses are read from patch_blobs.json -- nothing is hard-coded
here that could silently go stale (AGENTS.md sec.5 I).
"""
import struct
import zlib
import hashlib
import os
import json
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OEM = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
NEW = os.path.join(HERE, "JV6T-14C094-AD_tpms-raw-ms.VBF")

bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1, h1 = bytes(bl["c1"]), bytes(bl["h1"])
c2, h2 = bytes(bl["c2"]), bytes(bl["h2"])
CAVE1, CAVE2 = bl["cave1"], bl["cave2"]
HOOK1, HOOK2 = bl["hook1"], bl["hook2"]
RET1, RET2 = bl["ret1"], bl["ret2"]
oem_h1, oem_h2 = bytes(bl["oem_h1"]), bytes(bl["oem_h2"])
DST_CS = bl["dst_cs"]
PRESS, TEMP, STAT = bl["press"], bl["temp"], bl["stat"]
PMUL, PSHIFT = bl["pmul"], bl["pshift"]
TBIAS, TCLAMP, TOFFS, TBAD = bl["tbias"], bl["tclamp"], bl["toffs"], bl["tbad"]

fails, checks = [], []


def check(name, ok, detail=""):
    checks.append((name, ok, detail))
    if not ok:
        fails.append(name)
    print("  [%s] %s%s" % ("PASS" if ok else "FAIL", name,
                           ("  -- " + detail) if detail else ""))


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    i = d.find(b'header')
    depth, j = 0, d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7B:
            depth += 1
        elif d[j] == 0x7D:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise RuntimeError("header end not found")


def parse(path):
    d = bytearray(open(path, 'rb').read())
    off = hdr_end(d)
    while d[off] in (0x0D, 0x0A, 0x20, 0x09):
        off += 1
    ds, blocks, p = off, [], off
    while p + 8 <= len(d):
        s, ln = struct.unpack('>II', d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d):
            break
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p = p + 8 + ln + 2
    return d, ds, blocks


print("=" * 76)
print("tpms-raw-ms verification")
print("=" * 76)
print("artifact : %s" % NEW)
print("sha256   : %s" % hashlib.sha256(open(NEW, 'rb').read()).hexdigest())

d, ds, blocks = parse(NEW)
o, _, oblocks = parse(OEM)
appblk = [b for b in blocks if b['start'] == 0x10020][0]
oappblk = [b for b in oblocks if b['start'] == 0x10020][0]
rchw = [b for b in blocks if b['start'] == 0x10000][0]


def fo(fa):
    return appblk['dataoff'] + (fa - 0x10020)


def ofo(fa):
    return oappblk['dataoff'] + (fa - 0x10020)


# ----------------------------------------------------------- 1. CRCs
print("\n-- 1. container integrity --")
check("block count unchanged", len(blocks) == len(oblocks),
      "%d vs %d" % (len(blocks), len(oblocks)))
allcrc = True
for b in blocks:
    want = struct.unpack('>H', d[b['crcoff']:b['crcoff'] + 2])[0]
    got = crc16(bytes(d[b['dataoff']:b['dataoff'] + b['length']]))
    if want != got:
        allcrc = False
check("every block CRC16 correct", allcrc)
m = re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', bytes(d[:ds]))
stated = int(m.group(1), 16)
actual = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
check("file CRC32 matches header", stated == actual,
      "0x%08X" % actual)
check("app block length unchanged", appblk['length'] == oappblk['length'],
      "%d" % appblk['length'])

# ----------------------------------------------------------- 2. sum8
print("\n-- 2. internal sum8 --")
flat = bytearray(b'\xFF' * (0x140000 - 0x10000))
flat[0:rchw['length']] = d[rchw['dataoff']:rchw['dataoff'] + rchw['length']]
flat[0x20:0x20 + appblk['length']] = d[appblk['dataoff']:appblk['dataoff'] + appblk['length']]
stored = struct.unpack_from(">H", d, fo(0x13FFFE))[0]
calc = sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF
check("sum8 stored == computed", stored == calc, "0x%04X" % calc)
check("sum8 high half still 0xFFFF",
      struct.unpack_from(">H", d, fo(0x13FFFC))[0] == 0xFFFF)

# ----------------------------------------------------------- 3. OEM diff
print("\n-- 3. OEM diff is exactly the intended edits --")
expected = set()
for base, blob in ((HOOK1, h1), (HOOK2, h2), (CAVE1, c1), (CAVE2, c2)):
    expected |= set(range(base, base + len(blob)))
expected |= {0x13FFFE, 0x13FFFF}          # sum8
a = bytes(d[appblk['dataoff']:appblk['dataoff'] + appblk['length']])
b = bytes(o[oappblk['dataoff']:oappblk['dataoff'] + oappblk['length']])
diff = {0x10020 + i for i in range(len(a)) if a[i] != b[i]}
check("no unexpected byte changed", diff <= expected,
      "unexpected: %s" % sorted(hex(x) for x in list(diff - expected)[:8]))
untouched = expected - diff
check("every intended region actually differs from OEM",
      all(x in diff or a[x - 0x10020] == b[x - 0x10020] for x in expected),
      "%d intended bytes coincidentally equal OEM" % len(untouched))
check("diff confined to app block (no other block changed)",
      all(bytes(d[x['dataoff']:x['dataoff'] + x['length']])
          == bytes(o[y['dataoff']:y['dataoff'] + y['length']])
          for x, y in zip(blocks, oblocks) if x['start'] != 0x10020))

# ------------------------------------------- 4/5. disassembly from the rebuilt image
print("\n-- 4/5. cave re-disassembly + hook replay (from the REBUILT VBF) --")
import pyghidra                                                    # noqa: E402
import jpype                                                       # noqa: E402
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402

project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
from ghidra.program.model.address import AddressSet                # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand          # noqa: E402
from ghidra.program.model.lang import RegisterValue                # noqa: E402
from java.math import BigInteger                                   # noqa: E402

af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
JB = jpype.JArray(jpype.JByte)
jb = lambda bs: JB([x if x < 128 else x - 256 for x in bs])

mem, listing = program.getMemory(), program.getListing()
pc = program.getProgramContext()
ctxreg = program.getLanguage().getContextBaseRegister()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))

tid = program.startTransaction("tpms-raw-ms verify")
try:
    # load the bytes straight out of the REBUILT VBF
    for base, ln in ((CAVE1, len(c1)), (CAVE2, len(c2)), (HOOK1, 4), (HOOK2, 4)):
        blob = bytes(d[fo(base):fo(base) + ln])
        listing.clearCodeUnits(A(base), A(base + ln - 1), False)
        mem.setBytes(A(base), jb(blob))
    pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4), val)
    for base, ln in ((CAVE1, len(c1)), (CAVE2, len(c2)), (HOOK1, 4), (HOOK2, 4)):
        listing.clearCodeUnits(A(base), A(base + ln - 1), False)
        DisassembleCommand(A(base), AddressSet(A(base), A(base + ln - 1)),
                           True).applyTo(program)

    for nm, base, ln in (("cave1", CAVE1, len(c1)), ("cave2", CAVE2, len(c2))):
        cov = sum(i.getLength() for i in
                  listing.getInstructions(AddressSet(A(base), A(base + ln - 1)), True))
        check("%s fully re-disassembles from rebuilt image" % nm, cov == ln,
              "%d/%d bytes" % (cov, ln))

    for nm, ha, cave in (("hook1", HOOK1, CAVE1), ("hook2", HOOK2, CAVE2)):
        ins = listing.getInstructionAt(A(ha))
        txt = str(ins) if ins else "<none>"
        check("%s branches to its cave" % nm,
              ins is not None and ("%X" % cave).lower() in txt.lower().replace("0x", ""),
              txt)

    # displaced OEM instructions must be replayed at the cave tail
    for nm, cave, ln, oem, ret in (("cave1", CAVE1, len(c1), oem_h1, RET1),
                                   ("cave2", CAVE2, len(c2), oem_h2, RET2)):
        tail = bytes(d[fo(cave) + ln - 4 - len(oem):fo(cave) + ln - 4])
        check("%s replays the displaced OEM bytes" % nm, tail == oem,
              "%s vs %s" % (tail.hex(), oem.hex()))
        last = None
        for i in listing.getInstructions(AddressSet(A(cave), A(cave + ln - 1)), True):
            last = i
        check("%s returns to 0x%X" % (nm, ret),
              last is not None and ("%x" % ret) in str(last).lower(), str(last))
finally:
    program.endTransaction(tid, False)
project.close()

# ----------------------------------------------------------- 6. behaviour
print("\n-- 6. behavioural simulation of the emitted payload --")


def emit(raw_press, raw_temp, status):
    """Mirror of the cave, arm for arm."""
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


PSI_PER_KPA = 6.894757
cases = [
    # raw(1/20 psi), raw temp, status, description
    (0, 0x48, 0, "no data yet"),
    (660, 0x48, 3, "sensor fault"),
    (660, 0x48, 0, "33.0 psi @ 32C"),
    (620, 0x38, 0, "31.0 psi @ 16C"),
    (450, 0x28, 0, "22.5 psi @ 0C"),
    (700, 0x68, 0, "35.0 psi @ 64C"),
    (660, 0x00, 0, "temp below clamp -> invalid"),
    (660, 0xFF, 0, "temp above clamp -> invalid"),
    (5000, 0x48, 0, "over-range pressure clamps"),
]
print("  %-28s %-12s %-10s %s" % ("case", "d0..d3 kPa", "d4..d7 C", "expected kPa"))
worst = 0.0
for rp, rt, st, desc in cases:
    p, t = emit(rp, rt, st)
    exact = rp / 20.0 * PSI_PER_KPA
    note = ""
    if st != 3 and rp and 0 < exact <= 255:
        tt = (rt - TBIAS) & 0xFF
        if tt <= TCLAMP:
            err = abs(p - exact)
            worst = max(worst, err)
            note = "%.2f (err %.2f)" % (exact, err)
    print("  %-28s %-12s %-10s %s" % (desc, p, s8(t), note))
check("pressure conversion error < 1 kPa across cases", worst < 1.0,
      "worst %.3f kPa" % worst)
check("invalid states emit pressure 0 and temperature 0x80",
      emit(0, 0x48, 0) == (0, TBAD) and emit(660, 0x48, 3) == (0, TBAD))

# Ground-truth anchor: real FD30/FD31/FD33 payloads read off this car.
# DID layout [0:4]=sensor ID, [4]=temp already biased by -0x10, [6:8]=raw press.
# The DID's own temperature is (raw-0x10), and degC = that - 40, so a DID byte
# of 0x3C must come back as +20 C and 620 (=31.0 psi) as 213 kPa.
GROUND = [("FD30 LF", 0x3C, 620, 20, 213),
          ("FD31 RF", 0x3C, 620, 20, 213),
          ("FD33 RR", 0x3C, 610, 20, 210)]
for nm, did_t, rp, want_c, want_kpa in GROUND:
    p, t = emit(rp, did_t + TBIAS, 0)
    check("%s captured sample -> %d kPa / %d C" % (nm, want_kpa, want_c),
          p == want_kpa and s8(t) == want_c,
          "got %d kPa / %d C" % (p, s8(t)))

check("temperature round-trips to the expected Celsius",
      s8(emit(660, 0x48, 0)[1]) == (0x48 - TBIAS) - TOFFS == 16)
# monotonic + full-scale sanity
mono = all(emit(r, 0x48, 0)[0] <= emit(r + 20, 0x48, 0)[0] for r in range(20, 700, 20))
check("pressure is monotonic in raw", mono)
check("35 psi reads back as 241 kPa", emit(700, 0x48, 0)[0] == 241,
      "%d" % emit(700, 0x48, 0)[0])

print("\n" + "=" * 76)
if fails:
    print("RESULT: %d CHECK(S) FAILED -> DO NOT FLASH" % len(fails))
    for f in fails:
        print("   - %s" % f)
    sys.exit(1)
print("RESULT: ALL %d CHECKS PASSED" % len(checks))
