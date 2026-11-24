#!/usr/bin/env python3
"""tpms-raw-ms: assemble + round-trip the two TX-packer caves that publish the
RAW (pre-barometric-compensation) TPMS pressure and temperature on MS-CAN 0x281.

  DST gate  mbreg == 0xFFFC4200   MS CAN1 MB24 = 0x281   d0..d7 @ CS+8..CS+F
  no source mailbox: every value is read straight out of RAM.

Carrier: 0x281's TX descriptor has present_mask 0xE0, i.e. only d5/d6/d7 have a
backing frame-image byte; d0..d4 have no storage at all so no descriptor can
ever populate them.  The frame has no row in the MS-CAN database, streams a
constant 00 00 00 00 00 00 00 00 at 200 ms in every capture, and the car has no
consumer for it -- so the whole frame is taken (see 00_recon.py).  We inject at
the MAILBOX, i.e. after the packer has copied image->MB, so our bytes win for
d5..d7 too even though those are backed.

Layout on MS 0x281 (corner index 0=LF 1=RF 2=RR 3=LR, proven by which DID
reader passes which index: FD30->0 FD31->1 FD33->2 FD32->3):

    d0..d3 = raw pressure, kPa, u8   (0 = invalid/no data)
    d4..d7 = raw temperature, degC, s8 (0x80 = invalid/no data)

Scaling, both derived from the firmware itself:

  pressure  bank 0x40002CAA holds 1/20 psi absolute (DID 2813 reads the
            compensated twin and 0x340 transmits it as comp/20 = whole psi).
            kPa = raw * (1/20) * 6.894757 = raw * 0.344738
            implemented as (raw * 2825) >> 13 = raw * 0.3448486  (+0.03%)
            then clamped to 255 (=255 kPa, ample for this car).

  temperature bank 0x40002CBC.  The FD30..FD33 DID readers emit `raw - 0x10`
            and clamp the result to 0..0xA5 (165).  A 0..165 span with the
            Ford -40 degC offset is exactly the -40..+125 degC sensor range,
            which is what fixes the offset:
                degC = (raw - 0x10) - 40
            Out-of-clamp values are reported as 0x80 (invalid).

Validity: the per-corner sensor-status bank 0x400027E2 uses 3 = Fault (read as
`if (status != 3)` by FUN_000d1844 before it trusts a corner).  Fault, or a
zero raw pressure, emits pressure 0 and temperature 0x80.
"""
import os
import json
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
from ghidra.app.plugin.assembler import Assemblers                 # noqa: E402
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock  # noqa: E402
from ghidra.program.model.address import AddressSet                # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand          # noqa: E402
from ghidra.program.model.lang import RegisterValue                # noqa: E402
from java.math import BigInteger                                   # noqa: E402

af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))


def asm1(a, line):
    return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), line, CTX))


def jb(bs):
    return JB([b if b < 128 else b - 256 for b in bs])


DST_CS = 0xFFFC4200          # MS CAN1 MB24 -> 0x281
PRESS = 0x40002CAA           # u16 per corner, 1/20 psi, stride 2
TEMP = 0x40002CBC            # u8  per corner, stride 1
STAT = 0x400027E2            # u8  per corner, stride 1, 3 = Fault

PMUL, PSHIFT = 2825, 13      # kPa = (raw * 2825) >> 13
TBIAS = 0x10                 # the DID readers' bias
TCLAMP = 0xA5                # the DID readers' upper clamp
TOFFS = 40                   # Ford degC offset
TBAD = 0x80                  # invalid temperature sentinel


def build_cave(cave_addr, ret_addr, mbreg, disp_lines):
    P = [
        "e_stwu r1,-0x20(r1)", "e_stw r0,0x1C(r1)",
        "e_stw r3,0x18(r1)", "e_stw r4,0x14(r1)",
        "e_stw r5,0x10(r1)", "e_stw r6,0xC(r1)",

        # ---- gate: is the 0x281 mailbox the one being packed? ----
        "e_lis r0,0x%04X" % (DST_CS >> 16), "e_or2i r0,0x%04X" % (DST_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        "e_lis r3,0x%04X" % ((DST_CS + 8) >> 16),
        "e_or2i r3,0x%04X" % ((DST_CS + 8) & 0xFFFF),   # r3 = &d0
    ]

    for i in range(4):
        bad = "BAD%d" % i
        nxt = "NXT%d" % i
        hi = "HI%d" % i
        P += [
            # ---- status: 3 == Fault -> invalid ----
            "e_lis r4,0x%04X" % ((STAT + i) >> 16),
            "e_or2i r4,0x%04X" % ((STAT + i) & 0xFFFF),
            "e_lbz r0,0x0(r4)",
            "e_cmpli cr0,r0,0x3", ("BEQ", bad),

            # ---- raw pressure -> kPa ----
            "e_lis r4,0x%04X" % ((PRESS + 2 * i) >> 16),
            "e_or2i r4,0x%04X" % ((PRESS + 2 * i) & 0xFFFF),
            "e_lhz r5,0x0(r4)",
            "e_cmpli cr0,r5,0x0", ("BEQ", bad),
            # no e_mulli in VLE (probe_mnemonics.py): multiply via a register
            "e_li r6,0x%X" % PMUL,
            "se_mullw r5,r6",
            "e_srwi r5,r5,0x%X" % PSHIFT,
            "e_cmpli cr0,r5,0xFF", ("BLE", hi),
            "e_li r5,0xFF",
            ("LBL", hi),

            # ---- raw temperature -> degC (s8) ----
            "e_lis r4,0x%04X" % ((TEMP + i) >> 16),
            "e_or2i r4,0x%04X" % ((TEMP + i) & 0xFFFF),
            "e_lbz r6,0x0(r4)",
            "e_add16i r6,r6,-0x%X" % TBIAS,
            "e_andi r6,r6,0xFF",
            "e_cmpli cr0,r6,0x%X" % TCLAMP, ("BGT", bad),
            "e_add16i r6,r6,-0x%X" % TOFFS,
            "e_andi r6,r6,0xFF",
            ("B", nxt),

            ("LBL", bad),
            "se_li r5,0x0",
            "e_li r6,0x%X" % TBAD,

            ("LBL", nxt),
            "e_stb r5,0x%X(r3)" % i,            # d0..d3 = pressure kPa
            "e_stb r6,0x%X(r3)" % (4 + i),      # d4..d7 = temperature degC
        ]

    P += [("LBL", "DONE")]

    tail = ["e_lwz r0,0x1C(r1)", "e_lwz r3,0x18(r1)", "e_lwz r4,0x14(r1)",
            "e_lwz r5,0x10(r1)", "e_lwz r6,0xC(r1)",
            "e_add16i r1,r1,0x20"] + disp_lines + [("BR",)]
    items = P + tail

    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k in ("BNE", "BEQ", "BLE", "BGT"):
                return len(asm1(a, "e_b%s cr0,0x%X" % (k.lower()[1:], a + 0x100)))
            if k == "B":
                return len(asm1(a, "e_b 0x%X" % (a + 0x100)))
            if k == "BR":
                return len(asm1(a, "e_b 0x%X" % ret_addr))
            if k == "LBL":
                return 0
        return len(asm1(a, it))

    # two passes: labels can sit after their forward references
    labels = {}
    for _ in range(2):
        a = cave_addr
        addrs = []
        for it in items:
            if isinstance(it, tuple) and it[0] == "LBL":
                labels[it[1]] = a
            addrs.append(a)
            a += size(it, a)
        end = a

    out = bytearray()
    for it, a in zip(items, addrs):
        if isinstance(it, tuple):
            k = it[0]
            if k == "LBL":
                continue
            if k in ("BNE", "BEQ", "BLE", "BGT"):
                line = "e_b%s cr0,0x%X" % (k.lower()[1:], labels[it[1]])
            elif k == "B":
                line = "e_b 0x%X" % labels[it[1]]
            elif k == "BR":
                line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    assert len(out) == end - cave_addr, "size pass disagreed with emit pass"
    return bytes(out), end


# Fresh caves in the app-block 0xFF padding (run 0x1170F3..0x13FFFE), clear of
# acc-fix/rke-lock (0x117100/0x117400), bscurrent-ms (0x118000/0x118200) and
# pwmde (0x11A400/0x11A500) so this mod can be combined with any of them.
CAVE1_ADDR = 0x118800
CAVE2_ADDR = 0x118C00
HOOK1, RET1 = 0x000FC2C2, 0x000FC2C6
HOOK2, RET2 = 0x000FC440, 0x000FC444
OEM_H1 = bytes([0x5C, 0xEA, 0x00, 0x00])            # e_sth r7,0x0(r10)
OEM_H2 = bytes([0x00, 0xE7, 0xB0, 0x7D])            # se_extzh r7 ; se_sth r7,0x0(r29)

c1, e1 = build_cave(CAVE1_ADDR, RET1, "r10", ["e_sth r7,0x0(r10)"])
h1 = asm1(HOOK1, "e_b 0x%X" % CAVE1_ADDR)
c2, e2 = build_cave(CAVE2_ADDR, RET2, "r29", ["se_extzh r7", "se_sth r7,0x0(r29)"])
h2 = asm1(HOOK2, "e_b 0x%X" % CAVE2_ADDR)
print("cave1 len=%d end=0x%X ; cave2 len=%d end=0x%X" % (len(c1), e1, len(c2), e2))
assert e1 <= CAVE2_ADDR, "cave1 overruns cave2"
assert e2 < 0x13FFFE, "cave2 outside the sum8-covered app block"

# guard: the caves must land in virgin 0xFF padding
raw = open(ROOT + "/work/flash_merged.bin", "rb").read()
for nm, lo, ln in (("cave1", CAVE1_ADDR, len(c1)), ("cave2", CAVE2_ADDR, len(c2))):
    assert set(raw[lo:lo + ln]) == {0xFF}, "%s target is not 0xFF padding" % nm
assert raw[HOOK1:HOOK1 + 4] == OEM_H1, "HOOK1 OEM bytes differ"
assert raw[HOOK2:HOOK2 + 4] == OEM_H2, "HOOK2 OEM bytes differ"
print("guards OK: caves are virgin 0xFF padding, hook OEM bytes match")

mem = program.getMemory()
listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister()
pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("tpms-raw-ms roundtrip")
try:
    listing.clearCodeUnits(A(CAVE1_ADDR - 0x10), A(CAVE2_ADDR + 0x400), False)
    pc.setRegisterValue(A(CAVE1_ADDR), A(CAVE2_ADDR + len(c2) + 4), val)
    mem.setBytes(A(CAVE1_ADDR), jb(c1))
    mem.setBytes(A(CAVE2_ADDR), jb(c2))
    for ha, hb in ((HOOK1, h1), (HOOK2, h2)):
        listing.clearCodeUnits(A(ha), A(ha + len(hb) - 1), False)
        mem.setBytes(A(ha), jb(hb))
    for lo, hi in ((CAVE1_ADDR, CAVE1_ADDR + len(c1)),
                   (CAVE2_ADDR, CAVE2_ADDR + len(c2)),
                   (HOOK1, HOOK1 + 4), (HOOK2, HOOK2 + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)

    nins = {}
    for tag, lo, n in (("CAVE1 (packer1 FUN_000fc218, mbreg r10)", CAVE1_ADDR, len(c1)),
                       ("CAVE2 (packer2 FUN_000fc2f6, mbreg r29)", CAVE2_ADDR, len(c2))):
        print("\n=== %s ===" % tag)
        cnt = 0
        cov = 0
        for ins in listing.getInstructions(AddressSet(A(lo), A(lo + n - 1)), True):
            bb = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
            print("  %s %-12s %s" % (ins.getAddress(), bb, ins))
            cnt += 1
            cov += ins.getLength()
        nins[tag] = (cnt, cov, n)
        assert cov == n, "%s: disassembly covered %d of %d bytes" % (tag, cov, n)
    print("\nround-trip: every cave byte re-disassembled to an instruction")
    print("=== HOOK1 %s / HOOK2 %s ===" % (listing.getInstructionAt(A(HOOK1)),
                                           listing.getInstructionAt(A(HOOK2))))
finally:
    program.endTransaction(tid, False)      # discard: round-trip only

HERE = os.path.dirname(os.path.abspath(__file__))
json.dump({"c1": list(c1), "h1": list(h1), "c2": list(c2), "h2": list(h2),
           "cave1": CAVE1_ADDR, "cave2": CAVE2_ADDR,
           "hook1": HOOK1, "hook2": HOOK2, "ret1": RET1, "ret2": RET2,
           "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
           "dst_cs": DST_CS, "press": PRESS, "temp": TEMP, "stat": STAT,
           "pmul": PMUL, "pshift": PSHIFT, "tbias": TBIAS, "tclamp": TCLAMP,
           "toffs": TOFFS, "tbad": TBAD},
          open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
print("\nsaved patch_blobs.json")
project.close()
