#!/usr/bin/env python3
"""all13-hold: reproduce the ENTIRE SBL/bootloader output state from an app cave.
Holds every pad that the SBL dump showed HIGH, at its exact SBL PCR + GPDO=1,
every tick. This recreates the 'ignition-active' state the operator saw with
PBL-only boot. If the ignition relay closes, binary-search the subset next.

SBL-high pads + their captured PCR (from backup_C3F90040...bin):
  PA5=0A00 PA7=0A00 PB2=0700 PC6=0600 PC8=0600 PD12=0300 PD14=0200
  PD15=0200 PE13=0300 PG11=0200 PI5=0200 PJ0=0300 PJ1=0200
PCR addr = 0xC3F90040 + pad*2 ; GPDO addr = 0xC3F90600 + pad.

Hook FUN_00041350 @0x4135C, continue 0x41360. Arm ALL13_ARM @0x40011068:
  1 = hold all 13 (PCR+GPDO=1) ; 2 = release all (GPDO=0) ; else OEM.
Cave 0x11A300.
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
CAVE = 0x11A300
ALL13_ARM = 0x40011068

PADS = [(0x05,0x0A00),(0x07,0x0A00),(0x12,0x0700),(0x26,0x0600),(0x28,0x0600),
        (0x3C,0x0300),(0x3D,0x0200) if False else (0x3E,0x0200),(0x3F,0x0200),
        (0x4D,0x0300),(0x6B,0x0200),(0x85,0x0200),(0x90,0x0300),(0x91,0x0200)]

# helper to build addr in r6 then store
def hold_pad(pad, pcr):
    pcr_addr = 0xC3F90040 + pad * 2
    gpdo_addr = 0xC3F90600 + pad
    seq = []
    # PCR = pcr (halfword)
    seq += ["e_lis r6,0x%04X" % ((pcr_addr >> 16) & 0xFFFF), "e_add16i r6,r6,0x%04X" % (pcr_addr & 0xFFFF),
            "e_li r7,0x%04X" % pcr, "se_sth r7,0x0(r6)"]
    # GPDO = 1 (byte)
    seq += ["e_lis r6,0x%04X" % ((gpdo_addr >> 16) & 0xFFFF), "e_add16i r6,r6,0x%04X" % (gpdo_addr & 0xFFFF),
            "se_li r7,0x1", "se_stb r7,0x0(r6)"]
    return seq

def rel_pad(pad):
    gpdo_addr = 0xC3F90600 + pad
    return ["e_lis r6,0x%04X" % ((gpdo_addr >> 16) & 0xFFFF), "e_add16i r6,r6,0x%04X" % (gpdo_addr & 0xFFFF),
            "se_li r7,0x0", "se_stb r7,0x0(r6)"]

items = ["e_lis r7,0x4001", "e_add16i r7,r7,0x1068", "e_lbz r7,0x0(r7)",
         "se_cmpi r7,0x1", ("BNE", "CHK2")]
for pad, pcr in PADS:
    items += hold_pad(pad, pcr)
items += [("PASS_BR",), ("LBL", "CHK2"), "se_cmpi r7,0x2", ("BNE", "PASS")]
for pad, pcr in PADS:
    items += rel_pad(pad)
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
assert end < CAVE + 0x400, "cave too long, adjust spacing"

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
        if n < 12: print("  %s %s" % (ins.getAddress(), ins))
        n += 1
    print("  ... (%d instrs total)" % n)
finally:
    program.endTransaction(tid, False)
json.dump({"cave": list(cave), "hook": list(hook), "cave_addr": CAVE, "hook_addr": HOOK,
           "oem_hook": OEM, "all13_arm": ALL13_ARM, "cont": CONT, "pads": [p for p, _ in PADS]},
          open(os.path.join(HERE, "all13_blobs.json"), "w"), indent=1)
print("saved all13_blobs.json")
project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
