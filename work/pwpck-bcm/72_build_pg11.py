#!/usr/bin/env python3
"""pg11-hold: hold pad PG11 (0x6B) EXACTLY as the SBL/bootloader leaves it, from an
app cave -- PCR=0x0200 (GPIO output, OBE=1) AND GPDO=1, refreshed every tick.

SBL dump proved PG11 is high in bootloader (ignition-active) state and the app never
touches it (drops low). This forces both its config and level continuously.

Hook FUN_00041350 @0x4135C (e_lis r31,0x4000), continue 0x41360.
Arm PG11_ARM @0x40011067: 1=hold(PCR=0200,GPDO=1) ; 2=release(GPDO=0) ; else OEM.
Cave 0x11A200.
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
OEM = [0x73, 0xE8, 0xE0, 0x00]   # e_lis r31,0x4000
CONT = 0x41360
CAVE = 0x11A200
PG11_ARM = 0x40011067

# PG11: PCR 0xC3F90116 (halfword) = 0x0200 ; GPDO 0xC3F9066B (byte) = 1/0
items = [
    "e_lis r7,0x4001", "e_add16i r7,r7,0x1067", "e_lbz r7,0x0(r7)",
    "se_cmpi r7,0x1", ("BNE", "CHK2"),
    # HOLD: PCR = 0x0200 (config as GPIO output)
    "e_lis r6,0xC3F9", "e_add16i r6,r6,0x0116", "e_li r7,0x0200", "se_sth r7,0x0(r6)",
    # GPDO = 1
    "e_lis r6,0xC3F9", "e_add16i r6,r6,0x066B", "se_li r7,0x1", "se_stb r7,0x0(r6)",
    ("PASS_BR",),
    ("LBL", "CHK2"),
    "se_cmpi r7,0x2", ("BNE", "PASS"),
    # RELEASE: GPDO = 0 (leave PCR as output)
    "e_lis r6,0xC3F9", "e_add16i r6,r6,0x066B", "se_li r7,0x0", "se_stb r7,0x0(r6)",
    ("LBL", "PASS"),
    "e_lis r31,0x4000", ("CONTBR",),
]

def size(it, a):
    if isinstance(it, tuple):
        k = it[0]
        if k == "BNE": return len(asm1(a, "e_bne cr0,0x%X" % (a + 0x400)))
        if k == "PASS_BR": return len(asm1(a, "e_b 0x%X" % (a + 0x400)))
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
    print("\n=== PG11-HOLD CAVE ===")
    for ins in listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-14s %s" % (ins.getAddress(), b, ins))
    print("=== HOOK %s ===" % listing.getInstructionAt(A(HOOK)))
finally:
    program.endTransaction(tid, False)

json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE, "hook_addr": HOOK,
           "oem_hook": OEM, "pg11_arm": PG11_ARM, "cont": CONT},
          open(os.path.join(HERE, "pg11_blobs.json"), "w"), indent=1)
print("\nsaved pg11_blobs.json")
project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
