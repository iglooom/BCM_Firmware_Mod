#!/usr/bin/env python3
"""emios-hold: force the 5 eMIOS channels that are ACTIVE in the SBL/ignition-active
state to their exact captured values every tick, from an app cave.

From SBL eMIOS dump (backup_C3FA0000...): active output-compare channels
  ch  base        A  B  CTRL(+0xC)
  7   0xC3FA0100  1  1  0x01000201
  18  0xC3FA0260  1  1  0x01000001
  20  0xC3FA02A0  1  1  0x01000201
  21  0xC3FA02C0  1  1  0x01000001
  22  0xC3FA02E0  1  1  0x01000001
Write A(+0), B(+4), then CTRL(+0xC) last (CTRL enables the mode).

Hook FUN_00041350 @0x4135C, continue 0x41360. Arm EMIOS_ARM @0x40011069:
  1 = force all 5 channels to SBL values ; 2 = disable (CTRL=0) ; else OEM.
Cave 0x11A600 (clear of prior caves; enough room, ~ up to 0x11A800).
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

HOOK = 0x4135C
OEM = [0x73, 0xE8, 0xE0, 0x00]
CONT = 0x41360
CAVE = 0x11A600
EMIOS_ARM = 0x40011069

CH = [(0xC3FA0100, 0x01000201), (0xC3FA0260, 0x01000001), (0xC3FA02A0, 0x01000201),
      (0xC3FA02C0, 0x01000001), (0xC3FA02E0, 0x01000001)]

def loadconst(reg, v):
    return ["e_lis %s,0x%04X" % (reg, (v >> 16) & 0xFFFF), "e_or2i %s,0x%04X" % (reg, v & 0xFFFF)]

def hold_ch(base, ctrl):
    seq = loadconst("r6", base)
    seq += ["se_li r7,0x1", "e_stw r7,0x0(r6)", "e_stw r7,0x4(r6)"]   # A=1, B=1
    seq += loadconst("r7", ctrl) + ["e_stw r7,0xC(r6)"]              # CTRL
    return seq

def dis_ch(base):
    seq = loadconst("r6", base) + ["se_li r7,0x0", "e_stw r7,0xC(r6)"]  # CTRL=0
    return seq

items = ["e_lis r7,0x4001", "e_add16i r7,r7,0x1069", "e_lbz r7,0x0(r7)",
         "se_cmpi r7,0x1", ("BNE", "CHK2")]
for base, ctrl in CH: items += hold_ch(base, ctrl)
items += [("PASS_BR",), ("LBL", "CHK2"), "se_cmpi r7,0x2", ("BNE", "PASS")]
for base, ctrl in CH: items += dis_ch(base)
items += [("LBL", "PASS"), "e_lis r31,0x4000", ("CONTBR",)]

def size(it, a):
    if isinstance(it, tuple):
        k = it[0]
        if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x800)))
        if k == "PASS_BR": return len(asm1(a, "e_b 0x%X" % (a + 0x800)))
        if k == "CONTBR": return len(asm1(a, "e_b 0x%X" % CONT))
        if k == "LBL": return 0
    return len(asm1(a, it))

addrs = []; a = CAVE; labels = {}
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
        elif k == "PASS_BR": line = "e_b 0x%X" % labels["PASS"]
        elif k == "CONTBR": line = "e_b 0x%X" % CONT
    else:
        line = it
    out += asm1(a, line)
cave = bytes(out)
hook = asm1(HOOK, "e_b 0x%X" % CAVE)
print("cave len=%d end=0x%X ; hook=%s" % (len(cave), end, hook.hex()))
assert end < CAVE + 0x600, "cave too long"

mem = program.getMemory(); listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister(); pc = program.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("v")
try:
    _b = JB(4); mem.getBytes(A(HOOK), _b); cur = bytes(x & 0xFF for x in _b)
    assert list(cur) == OEM, "OEM mismatch: %s" % cur.hex()
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x10), False)
    listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), val)
    mem.setBytes(A(CAVE), jb(cave)); mem.setBytes(A(HOOK), jb(hook))
    for lo, hi in ((CAVE, CAVE + len(cave)), (HOOK, HOOK + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    print("hook -> %s ; cave head:" % listing.getInstructionAt(A(HOOK)))
    n = 0
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        if n < 14: print("  %s %s" % (ins.getAddress(), ins))
        n += 1
    print("  ... (%d instrs)" % n)
finally:
    program.endTransaction(tid, False)
json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE, "hook_addr": HOOK,
           "oem_hook": OEM, "emios_arm": EMIOS_ARM, "cont": CONT,
           "channels": [b for b, _ in CH]},
          open(os.path.join(HERE, "emios_blobs.json"), "w"), indent=1)
print("saved emios_blobs.json")
project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
