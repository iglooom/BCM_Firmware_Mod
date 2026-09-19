#!/usr/bin/env python3
"""pwpck-bcm: build & round-trip the two TX-packer caves that emit ImmoControlCmd_T1
(HS-CAN 0x150 d2 low-3) from a scratch arm byte, so a patched PCM (v2) reports
PwPck_D_Stat = 8 (remote-started) while running.

Model: work/acc-fix/build_caves.py (same generic packer hooks, same caves, same
displaced instructions). Only the mailbox gate, the payload pointer and the cave
logic change.

  gate      mbreg == 0xFFFC00A0  (HS-CAN mailbox idx 2 = 0x150 CS word)
  payload   d2 at 0xFFFC00AA  (CS+0x0A)
  arm byte  L @ 0x40011000  (proven-unused SRAM, zeroed at boot)
            L==2 -> d2[2:0]=NONMOTIVE(2) -> PCM PwPck 8
            L==1 -> d2[2:0]=MOTIVE(1)    -> PCM PwPck 5
            else -> pass through (no write); negative control for L in {0,3,4,5}
  RMW only low 3 bits: d2 = (d2 & 0xF8) | cmd  -- never clobber d2 bits 3..7
"""
import os, pyghidra, jpype, json
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject

project = GhidraProject.openProject(
    "/home/gl/Projects/ford/BCM/Research/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
from ghidra.app.plugin.assembler import Assemblers
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])

GATE = 0xFFFC00A0   # 0x150 mailbox CS word (idx 2). d2 = GATE + 0x0A.


def build_cave(cave_addr, ret_addr, mbreg, disp_lines):
    P = [
        "e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)",
        # gate: only act on the 0x150 mailbox
        "e_lis r0,0xFFFC", "e_or2i r0,0x00A0", "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        # r0 = arm byte L @ 0x40011000
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1000", "e_lbz r0,0x0(r4)",
        # L==2 -> NONMOTIVE
        "se_cmpi r0,0x2", ("BNE", "TRY1"),
        "e_lis r3,0xFFFC", "e_add16i r3,r3,0x00AA", "e_lbz r4,0x0(r3)",
        "e_and2i. r4,0xF8", "e_or2i r4,0x02", "e_stb r4,0x0(r3)", ("B", "DONE"),
        # L==1 -> MOTIVE
        ("LBL", "TRY1"),
        "se_cmpi r0,0x1", ("BNE", "DONE"),
        "e_lis r3,0xFFFC", "e_add16i r3,r3,0x00AA", "e_lbz r4,0x0(r3)",
        "e_and2i. r4,0xF8", "e_or2i r4,0x01", "e_stb r4,0x0(r3)",
        ("LBL", "DONE"),
    ]
    tail = ["e_lwz r0,0xC(r1)", "e_lwz r3,0x8(r1)", "e_lwz r4,0x4(r1)",
            "e_add16i r1,r1,0x10"] + disp_lines + [("BR",)]
    items = P + tail

    def size(it, a):
        if isinstance(it, tuple):
            k = it[0]
            if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x40)))
            if k == "B":   return len(asm1(a, "e_b 0x%X" % (a + 0x40)))
            if k == "BR":  return len(asm1(a, "e_b 0x%X" % ret_addr))
            if k == "LBL": return 0
        return len(asm1(a, it))

    addrs = []; a = cave_addr; labels = {}
    for it in items:
        if isinstance(it, tuple) and it[0] == "LBL": labels[it[1]] = a
        addrs.append(a); a += size(it, a)
    end = a
    out = bytearray()
    for it, a in zip(items, addrs):
        if isinstance(it, tuple):
            k = it[0]
            if k == "LBL": continue
            if k == "BNE": line = "e_bne cr0,0x%X" % labels[it[1]]
            elif k == "B": line = "e_b 0x%X" % labels[it[1]]
            elif k == "BR": line = "e_b 0x%X" % ret_addr
        else:
            line = it
        out += asm1(a, line)
    return bytes(out), end


CAVE1_ADDR = 0x117100; CAVE2_ADDR = 0x117300
c1, e1 = build_cave(CAVE1_ADDR, 0x000FC2C6, "r10", ["e_sth r7,0x0(r10)"])
h1 = asm1(0x000FC2C2, "e_b 0x%X" % CAVE1_ADDR)
c2, e2 = build_cave(CAVE2_ADDR, 0x000FC444, "r29", ["se_extzh r7", "se_sth r7,0x0(r29)"])
h2 = asm1(0x000FC440, "e_b 0x%X" % CAVE2_ADDR)
print("cave1 len=%d end=0x%X ; cave2 len=%d end=0x%X" % (len(c1), e1, len(c2), e2))
assert e1 < CAVE2_ADDR, "cave1 overruns cave2"
assert e2 < CAVE2_ADDR + 0x200, "cave2 too long"

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    # clear a generous span (the shipped DB may already hold acc-fix instructions here)
    listing.clearCodeUnits(A(CAVE1_ADDR - 0x10), A(CAVE2_ADDR + 0x200), False)
    pc.setRegisterValue(A(CAVE1_ADDR), A(CAVE2_ADDR + len(c2) + 4), val)
    mem.setBytes(A(CAVE1_ADDR), jb(c1)); mem.setBytes(A(CAVE2_ADDR), jb(c2))
    for ha, hb in ((0x000FC2C2, h1), (0x000FC440, h2)):
        listing.clearCodeUnits(A(ha), A(ha + len(hb) - 1), False); mem.setBytes(A(ha), jb(hb))
    for lo, hi in ((CAVE1_ADDR, CAVE1_ADDR + len(c1)), (CAVE2_ADDR, CAVE2_ADDR + len(c2)),
                   (0x000FC2C2, 0x000FC2C6), (0x000FC440, 0x000FC444)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== CAVE1 (packer1, hook 0xFC2C2 -> mbreg r10) ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE1_ADDR), A(CAVE1_ADDR + len(c1) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    print("\n=== CAVE2 (packer2, hook 0xFC440 -> mbreg r29) ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE2_ADDR), A(CAVE2_ADDR + len(c2) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    print("\n=== HOOK1 %s / HOOK2 %s ===" % (
        listing.getInstructionAt(A(0xFC2C2)), listing.getInstructionAt(A(0xFC440))))
finally:
    program.endTransaction(tid, False)   # discard: read-only DB, we only wanted the round-trip

HERE = os.path.dirname(os.path.abspath(__file__))
json.dump({"c1": list(c1), "h1": list(h1), "c2": list(c2), "h2": list(h2),
           "cave1": CAVE1_ADDR, "cave2": CAVE2_ADDR,
           "hook1": 0x000FC2C2, "hook2": 0x000FC440,
           "oem_h1": [0x5C, 0xEA, 0x00, 0x00], "oem_h2": [0x00, 0xE7, 0xB0, 0x7D],
           "gate": GATE, "arm_byte": 0x40011000},
          open(os.path.join(HERE, "patch_blobs.json"), "w"), indent=1)
print("\nsaved patch_blobs.json")
project.close()
