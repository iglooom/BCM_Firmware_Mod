#!/usr/bin/env python3
"""bscurrent-ms: assemble + round-trip the two TX-packer caves that mirror
battery current from HS-CAN 0x150 onto MS-CAN 0x280 d0/d1.

  SRC gate  mbreg == 0xFFFC00A0   HS CAN0 MB2  = 0x150   d0..d2 @ CS+8..CS+A
  DST gate  mbreg == 0xFFFC41F0   MS CAN1 MB23 = 0x280   d0,d1  @ CS+8,CS+9
  scratch   0x40011010..0x40011011

Carrier choice: 0x280's TX descriptor has present_mask 0xFC, i.e. d0 and d1
have NO backing frame-image byte.  The firmware has nowhere to store them, so
no descriptor can ever write them -- structural proof they are free, unlike
0x215 d0..d3 (present_mask 0xFF) which are a reserved side-parking-sensor
payload slot.  See 04_carrier_hunt.py.

Layout on MS 0x280 (2 bytes, so the UB rides in a spare bit):
    d0 = UB<<7 | (HS_d0 & 0x3F)      d1 = HS_d1
    cur_A = (((d0 & 0x3F) << 8) | d1) * 0.0625 - 512
    valid = d0 >> 7
d2..d7 are never touched (d3 = urea-level signal).

We capture at the MAILBOX, not the TX frame image, because the packer applies
the post-TX AND mask 0xCF to the 0x150 d2 image after every transmit, which
clears bit5 (= the UB); the mailbox holds the exact bytes going on the wire.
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


SRC_CS = 0xFFFC00A0     # HS CAN0 MB2  -> 0x150
DST_CS = 0xFFFC41F0     # MS CAN1 MB23 -> 0x280   (present_mask 0xFC: d0,d1 unbacked)
SCRATCH = 0x40011010    # 2 bytes

# Only d0/d1 of 0x280 are UNBACKED by the frame image, so the payload must fit
# in two bytes.  Battery current is 14 bits, leaving d0 bits 7..6 spare, so the
# _UB rides in d0 bit 7:
#
#     MS 0x280 d0 = UB<<7 | (HS d0 & 0x3F)      d1 = HS d1
#
# i.e. HS d2 bit5 (the _UB) is shifted left 2 into d0 bit 7.  d2..d7 of 0x280
# are never touched (d3 = urea-level signal, d2 is backed-but-unused).


def build_cave(cave_addr, ret_addr, mbreg, disp_lines):
    P = [
        "e_stwu r1,-0x20(r1)", "e_stw r0,0x1C(r1)",
        "e_stw r3,0x18(r1)", "e_stw r4,0x14(r1)", "e_stw r5,0x10(r1)",

        # ---- SRC: HS 0x150 being packed?  pack 14b current + UB -> scratch ----
        "e_lis r0,0x%04X" % (SRC_CS >> 16), "e_or2i r0,0x%04X" % (SRC_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "TRYDST"),
        "e_lis r3,0x%04X" % ((SRC_CS + 8) >> 16),
        "e_or2i r3,0x%04X" % ((SRC_CS + 8) & 0xFFFF),
        "e_lis r4,0x%04X" % (SCRATCH >> 16),
        "e_or2i r4,0x%04X" % (SCRATCH & 0xFFFF),
        "e_lbz r0,0x0(r3)",        # HS d0
        "e_andi r0,r0,0x3F",       # keep the 6 high bits of the 14-bit value
        "e_lbz r5,0x2(r3)",        # HS d2 (bit5 = the current validity bit)
        "e_andi r5,r5,0x20",
        "e_slwi r5,r5,0x2",        # 0x20 -> 0x80 : UB into bit 7
        "se_or r0,r5",
        "e_stb r0,0x0(r4)",
        "e_lbz r0,0x1(r3)",        # HS d1 = low 8 bits
        "e_stb r0,0x1(r4)",
        ("B", "DONE"),

        # ---- DST: MS 0x280 being packed?  emit scratch -> d0,d1 ----
        ("LBL", "TRYDST"),
        "e_lis r0,0x%04X" % (DST_CS >> 16), "e_or2i r0,0x%04X" % (DST_CS & 0xFFFF),
        "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        "e_lis r3,0x%04X" % ((DST_CS + 8) >> 16),
        "e_or2i r3,0x%04X" % ((DST_CS + 8) & 0xFFFF),
        "e_lis r4,0x%04X" % (SCRATCH >> 16),
        "e_or2i r4,0x%04X" % (SCRATCH & 0xFFFF),
        "e_lbz r0,0x0(r4)", "e_stb r0,0x0(r3)",
        "e_lbz r0,0x1(r4)", "e_stb r0,0x1(r3)",

        ("LBL", "DONE"),
    ]
    tail = ["e_lwz r0,0x1C(r1)", "e_lwz r3,0x18(r1)", "e_lwz r4,0x14(r1)",
            "e_lwz r5,0x10(r1)", "e_add16i r1,r1,0x20"] + disp_lines + [("BR",)]
    items = P + tail

    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k == "BNE":
                return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x40)))
            if k == "B":
                return len(asm1(a, "e_b 0x%X" % (a + 0x40)))
            if k == "BR":
                return len(asm1(a, "e_b 0x%X" % ret_addr))
            if k == "LBL":
                return 0
        return len(asm1(a, it))

    addrs = []
    a = cave_addr
    labels = {}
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
            if k == "BNE":
                line = "e_bne cr0,0x%X" % labels[it[1]]
            elif k == "B":
                line = "e_b 0x%X" % labels[it[1]]
            elif k == "BR":
                line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


# Fresh caves in the app-block 0xFF padding (run 0x1170F3..0x13FFFE), clear of
# the shipped acc-fix/rke-lock (0x117100/0x117400) and pwmde (0x11A400/0x11A500)
# caves so this mod is independently reviewable.
CAVE1_ADDR = 0x118000
CAVE2_ADDR = 0x118200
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

mem = program.getMemory()
listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister()
pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("bscurrent-ms roundtrip")
try:
    listing.clearCodeUnits(A(CAVE1_ADDR - 0x10), A(CAVE2_ADDR + 0x200), False)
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

    for tag, lo, n in (("CAVE1 (packer1 FUN_000fc218, mbreg r10)", CAVE1_ADDR, len(c1)),
                       ("CAVE2 (packer2 FUN_000fc2f6, mbreg r29)", CAVE2_ADDR, len(c2))):
        print("\n=== %s ===" % tag)
        for ins in listing.getInstructions(AddressSet(A(lo), A(lo + n - 1)), True):
            bb = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
            print("  %s %-12s %s" % (ins.getAddress(), bb, ins))
    print("\n=== HOOK1 %s / HOOK2 %s ===" % (listing.getInstructionAt(A(HOOK1)),
                                             listing.getInstructionAt(A(HOOK2))))
finally:
    program.endTransaction(tid, False)      # discard: round-trip only

HERE = os.path.dirname(os.path.abspath(__file__))
json.dump({"c1": list(c1), "h1": list(h1), "c2": list(c2), "h2": list(h2),
           "cave1": CAVE1_ADDR, "cave2": CAVE2_ADDR,
           "hook1": HOOK1, "hook2": HOOK2, "ret1": RET1, "ret2": RET2,
           "oem_h1": list(OEM_H1), "oem_h2": list(OEM_H2),
           "src_cs": SRC_CS, "dst_cs": DST_CS, "scratch": SCRATCH},
          open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
print("\nsaved patch_blobs.json")
project.close()
