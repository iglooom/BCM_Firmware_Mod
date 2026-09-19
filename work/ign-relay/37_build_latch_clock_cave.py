#!/usr/bin/env python3
"""Build a one-shot PG11/PC3 data + PC2 clock bench cave.

Hook the known periodic output fan FUN_00041350 at 0x4135C.  A command change
runs a three-tick transaction:
  tick 0: PC2=0, PG11/PC3=data
  tick 1: PC2=1 (positive edge)
  tick 2: PC2=0, acknowledge command

Command byte 0x40011100:
  0 = idle/re-arm; 1=00, 2=01, 3=10, 4=11 where bits are PG11,PC3.
Internal step/ack bytes are 0x40011101/02.  Default zero is pure OEM.
"""
import json
import os
import sys

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import jpype
import pyghidra

pyghidra.start()
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.plugin.assembler import Assemblers
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
PROJECT = os.path.join(ROOT, "ghidra_proj")
PROGRAM = "flash_merged.bin"
HOOK = 0x0004135C
CONT = 0x00041360
OEM = bytes([0x73, 0xE8, 0xE0, 0x00])  # e_lis r31,0x4000
CAVE = 0x0011A000
CMD = 0x40011100
STEP = 0x40011101
ACK = 0x40011102
GPDO_BASE = 0xC3F90600
PADS = {"pc2_clock": 0x22, "pc3_data": 0x23, "pg11_data": 0x6B}

project = GhidraProject.openProject(PROJECT, "BCM_C1MCA", False)
program = project.openProgram("/", PROGRAM, False)
af = program.getAddressFactory().getDefaultAddressSpace()
A = lambda x: af.getAddress(x)
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))


def asm1(addr, line):
    return bytes(int(x) & 0xFF for x in asm.assembleLine(A(addr), line, CTX))


def jb(data):
    return JB([b if b < 128 else b - 256 for b in data])


# r5=command, r6=scratch base, r7=step/value, r0=value. All are restored.
items = [
    "e_stwu r1,-0x20(r1)",
    "e_stw r0,0x08(r1)", "e_stw r5,0x0C(r1)",
    "e_stw r6,0x10(r1)", "e_stw r7,0x14(r1)",
    "e_lis r6,0x4001", "e_add16i r6,r6,0x1100",
    "e_lbz r5,0x0(r6)",
    "se_cmpi r5,0x0", ("BEQ", "RESET"),
    "se_cmpi r5,0x4", ("BGT", "PASS"),
    "e_lbz r0,0x2(r6)", "cmplw r5,r0", ("BEQ", "PASS"),
    "e_lbz r7,0x1(r6)",
    "se_cmpi r7,0x0", ("BEQ", "DATA"),
    "se_cmpi r7,0x1", ("BEQ", "CLOCK_HIGH"),
    # step 2 (or recovery): clock low, ack=cmd, step=0
    "e_lis r7,0xC3F9", "e_or2i r7,0x0600", "se_li r0,0x0",
    "e_stb r0,0x22(r7)", "e_stb r5,0x2(r6)", "e_stb r0,0x1(r6)",
    ("B", "PASS"),
    ("LBL", "CLOCK_HIGH"),
    "e_lis r7,0xC3F9", "e_or2i r7,0x0600", "se_li r0,0x1",
    "e_stb r0,0x22(r7)", "se_li r0,0x2", "e_stb r0,0x1(r6)",
    ("B", "PASS"),
    ("LBL", "DATA"),
    # clock low, map command-1 bit0->PG11 and bit1->PC3
    "e_lis r7,0xC3F9", "e_or2i r7,0x0600", "se_li r0,0x0",
    "e_stb r0,0x22(r7)", "e_addi r0,r5,-0x1",
    "se_mr r5,r0", "e_andi. r5,r5,0x1", "e_stb r5,0x6B(r7)",
    "se_srwi r0,0x1", "e_andi. r0,r0,0x1", "e_stb r0,0x23(r7)",
    "se_li r0,0x1", "e_stb r0,0x1(r6)", ("B", "PASS"),
    ("LBL", "RESET"),
    "se_li r0,0x0", "e_stb r0,0x1(r6)", "e_stb r0,0x2(r6)",
    ("LBL", "PASS"),
    "e_lwz r0,0x08(r1)", "e_lwz r5,0x0C(r1)",
    "e_lwz r6,0x10(r1)", "e_lwz r7,0x14(r1)",
    "e_add16i r1,r1,0x20", "e_lis r31,0x4000", ("CONT",),
]


def size(item, addr):
    if isinstance(item, tuple):
        kind = item[0]
        if kind in ("BEQ", "BGT"):
            op = "e_beq" if kind == "BEQ" else "e_bgt"
            return len(asm1(addr, "%s cr0,0x%X" % (op, addr + 0x200)))
        if kind == "B":
            return len(asm1(addr, "e_b 0x%X" % (addr + 0x200)))
        if kind == "CONT":
            return len(asm1(addr, "e_b 0x%X" % CONT))
        if kind == "LBL":
            return 0
    return len(asm1(addr, item))


addrs = []
labels = {}
pos = CAVE
for item in items:
    if isinstance(item, tuple) and item[0] == "LBL":
        labels[item[1]] = pos
    addrs.append(pos)
    pos += size(item, pos)

blob = bytearray()
for item, addr in zip(items, addrs):
    if isinstance(item, tuple):
        kind = item[0]
        if kind == "LBL":
            continue
        if kind == "BEQ":
            line = "e_beq cr0,0x%X" % labels[item[1]]
        elif kind == "BGT":
            line = "e_bgt cr0,0x%X" % labels[item[1]]
        elif kind == "B":
            line = "e_b 0x%X" % labels[item[1]]
        elif kind == "CONT":
            line = "e_b 0x%X" % CONT
    else:
        line = item
    blob += asm1(addr, line)

cave = bytes(blob)
hook = asm1(HOOK, "e_b 0x%X" % CAVE)
assert len(hook) == 4
assert pos < CAVE + 0x300
print("cave len=%d end=0x%X hook=%s" % (len(cave), pos, hook.hex().upper()))

# Static scratch proof in both analysis/build program: no references to the three cells.
rm = program.getReferenceManager()
for cell in (CMD, STEP, ACK):
    refs = list(rm.getReferencesTo(A(cell)))
    print("scratch 0x%08X refs=%d" % (cell, len(refs)))
    assert not refs

mem = program.getMemory()
listing = program.getListing()
ctxreg = program.getLanguage().getContextBaseRegister()
pc = program.getProgramContext()
ctxval = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
tid = program.startTransaction("roundtrip only")
try:
    old = JB(4)
    mem.getBytes(A(HOOK), old)
    assert bytes(x & 0xFF for x in old) == OEM
    listing.clearCodeUnits(A(CAVE - 0x10), A(CAVE + len(cave) + 0x10), False)
    listing.clearCodeUnits(A(HOOK), A(HOOK + 3), False)
    pc.setRegisterValue(A(CAVE), A(CAVE + len(cave) + 4), ctxval)
    mem.setBytes(A(CAVE), jb(cave))
    mem.setBytes(A(HOOK), jb(hook))
    for lo, hi in ((CAVE, CAVE + len(cave)), (HOOK, HOOK + 4)):
        listing.clearCodeUnits(A(lo), A(hi - 1), False)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
    decoded = list(listing.getInstructions(AddressSet(A(CAVE), A(CAVE + len(cave) - 1)), True))
    print("=== LATCH CLOCK CAVE ===")
    for ins in decoded:
        print("  %s %-12s %s" % (ins.getAddress(), " ".join("%02X" % (x & 0xFF) for x in ins.getBytes()), ins))
    print("HOOK", listing.getInstructionAt(A(HOOK)))
finally:
    program.endTransaction(tid, False)

out = {
    "cave": list(cave), "hook": list(hook), "cave_addr": CAVE,
    "hook_addr": HOOK, "oem_hook": list(OEM), "cont": CONT,
    "command": CMD, "step": STEP, "ack": ACK,
    "gpdo_base": GPDO_BASE, "pads": PADS,
    "commands": {"0": "idle/re-arm", "1": "PG11=0 PC3=0", "2": "PG11=1 PC3=0",
                 "3": "PG11=0 PC3=1", "4": "PG11=1 PC3=1"},
}
with open(os.path.join(HERE, "latch_clock_blobs.json"), "w") as fh:
    json.dump(out, fh, indent=1)
print("saved latch_clock_blobs.json")
project.close()
sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
