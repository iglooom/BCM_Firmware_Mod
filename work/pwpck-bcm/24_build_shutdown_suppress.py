#!/usr/bin/env python3
"""shutdown-suppress: cave that suppresses ImmoControlCmd_T1 = SHUTDOWN(6) on
HS-CAN 0x150 byte2, so the BCM can never send the uncredentialed CAN command that
immobilises the PCM and stops the engine (PWPCK_STATE_CHAIN.md §11).

Rule (from the doc, isolated by elimination):
    byte2 = (byte2 & 0xF8) | (cmd == 6 ? 0 : cmd)
i.e. when armed, rewrite command 6 -> 0 (IDLE); pass every other command through.
RMW low-3 only (byte2 upper bits carry ImpactTriggerOutputBCM/BSBattCurrent/etc).

Hooks the generic FlexCAN TX packers (same sites/caves style as acc-fix/pwpck),
gated on the 0x150 mailbox CS (idx 2 -> 0xFFFC00A0, d2 at CS+0x0A = 0xFFFC00AA).

Two hooks (single-frame packer r10, walker packer r29), two small caves.
Arm byte SUP_ARM @ 0x40011061:
    1 = suppress SHUTDOWN (safe: engine cannot be CAN-stopped by our own 0x150)
    else = passthrough (OEM; default) -> normal stop works (negative control)
"""
import os, pyghidra, jpype, json
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.plugin.assembler import Assemblers
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "pwpck-bcm")
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))
def asm1(a, l): return bytes(int(x) & 0xFF for x in asm.assembleLine(A(a), l, CTX))
def jb(bs): return JB([b if b < 128 else b - 256 for b in bs])

GATE = 0xFFFC00A0       # 0x150 mailbox CS (idx 2); d2 at GATE+0x0A
SUP_ARM = 0x40011061    # arm byte (clear of pwpck 0x...000, pin124 0x...060, poke 0x...020-2C)
CAVE1 = 0x11A400        # single-frame packer cave
CAVE2 = 0x11A480        # walker packer cave


def build_cave(cave_addr, ret_addr, mbreg, disp_lines):
    P = [
        "e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)",
        # only the 0x150 mailbox
        "e_lis r0,0xFFFC", "e_or2i r0,0x00A0", "cmplw %s,r0" % mbreg, ("BNE", "DONE"),
        # armed?
        "e_lis r4,0x4001", "e_add16i r4,r4,0x1061", "e_lbz r0,0x0(r4)",
        "se_cmpi r0,0x1", ("BNE", "DONE"),
        # read d2, if low3 == 6 -> clear to 0 (IDLE)
        "e_lis r3,0xFFFC", "e_add16i r3,r3,0x00AA", "e_lbz r4,0x0(r3)",
        "e_lbz r0,0x0(r3)", "e_andi. r0,r0,0x07", "se_cmpi r0,0x6", ("BNE", "DONE"),
        "e_and2i. r4,0xF8", "e_stb r4,0x0(r3)",      # low3 := 0, upper bits kept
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


c1, e1 = build_cave(CAVE1, 0x000FC2C6, "r10", ["e_sth r7,0x0(r10)"])
h1 = asm1(0x000FC2C2, "e_b 0x%X" % CAVE1)
c2, e2 = build_cave(CAVE2, 0x000FC444, "r29", ["se_extzh r7", "se_sth r7,0x0(r29)"])
h2 = asm1(0x000FC440, "e_b 0x%X" % CAVE2)
print("cave1 len=%d end=0x%X ; cave2 len=%d end=0x%X" % (len(c1), e1, len(c2), e2))
assert e1 <= CAVE2, "cave1 overruns cave2"
assert e2 <= CAVE2 + 0x180, "cave2 too long"

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    listing.clearCodeUnits(A(CAVE1 - 0x10), A(CAVE2 + 0x180), False)
    for ha, hb in ((0x000FC2C2, h1), (0x000FC440, h2)):
        listing.clearCodeUnits(A(ha), A(ha + len(hb) - 1), False)
    pc.setRegisterValue(A(CAVE1), A(CAVE2 + len(c2) + 4), val)
    mem.setBytes(A(CAVE1), jb(c1)); mem.setBytes(A(CAVE2), jb(c2))
    for ha, hb in ((0x000FC2C2, h1), (0x000FC440, h2)):
        mem.setBytes(A(ha), jb(hb))
    for lo, hi in ((CAVE1, CAVE1 + len(c1)), (CAVE2, CAVE2 + len(c2)),
                   (0x000FC2C2, 0x000FC2C6), (0x000FC440, 0x000FC444)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("\n=== SHUTDOWN-SUPPRESS CAVE1 (single packer r10) ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE1), A(CAVE1 + len(c1) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-12s %s" % (ins.getAddress(), b, ins))
    print("=== HOOK1 %s / HOOK2 %s ===" % (
        listing.getInstructionAt(A(0xFC2C2)), listing.getInstructionAt(A(0xFC440))))
finally:
    program.endTransaction(tid, False)

json.dump({"c1": list(c1), "h1": list(h1), "c2": list(c2), "h2": list(h2),
           "cave1": CAVE1, "cave2": CAVE2, "hook1": 0x000FC2C2, "hook2": 0x000FC440,
           "oem_h1": [0x5C, 0xEA, 0x00, 0x00], "oem_h2": [0x00, 0xE7, 0xB0, 0x7D],
           "gate": GATE, "sup_arm": SUP_ARM},
          open(os.path.join(HERE, "shutsup_blobs.json"), "w"), indent=1)
print("\nsaved shutsup_blobs.json")
project.close()
