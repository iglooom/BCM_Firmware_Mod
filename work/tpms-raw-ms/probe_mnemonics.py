#!/usr/bin/env python3
"""Probe which VLE mnemonic forms this Ghidra assembler accepts, so the cave
is built only from instruction forms that round-trip.  AGENTS.md sec.7: if a
mnemonic is rejected, find the same form in OEM code -- never guess encodings.
"""
import os
import pyghidra
import jpype

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                      # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", True)
program = project.openProgram("/", "flash_merged.bin", True)
from ghidra.app.plugin.assembler import Assemblers                 # noqa: E402
from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock  # noqa: E402

af = program.getAddressFactory().getDefaultAddressSpace()
A = af.getAddress
asm = Assemblers.getAssembler(program.getLanguage())
JB = jpype.JArray(jpype.JByte)
CTX = AssemblyPatternBlock.fromBytes(0, JB([0x20, 0, 0, 0]))

CANDIDATES = [
    # multiply by constant
    "mulli r5,r5,0xB09",
    "e_mulli r5,r5,0xB09",
    "e_mull2i r5,0xB09",
    "se_mullw r5,r6",
    "mullw r5,r5,r6",
    # shifts
    "e_srwi r5,r5,0xD",
    "se_srwi r5,0xD",
    "e_rlwinm r5,r5,0x13,0x13,0x1F",
    "srwi r5,r5,0xD",
    # compares / branches
    "e_cmpli cr0,r5,0xFF",
    "e_cmp16i r5,0xFF",
    "e_cmpl16i r5,0xFF",
    "se_cmpli r5,0x1F",
    "e_bgt cr0,0x118810",
    "e_ble cr0,0x118810",
    "e_beq cr0,0x118810",
    "e_bne cr0,0x118810",
    # loads / stores / imm
    "e_li r5,0xFF",
    "se_li r5,0x0",
    "e_lbz r0,0x0(r4)",
    "e_lhz r5,0x0(r4)",
    "e_stb r5,0x0(r3)",
    "e_add16i r6,r6,-0x10",
    "e_andi r6,r6,0xFF",
    "se_extzb r6",
    "e_lis r4,0x4000",
    "e_or2i r4,0x2CAA",
    "cmplw r10,r0",
    "se_sub r5,r6",
    "se_add r5,r6",
    "se_mr r5,r6",
    "e_stwu r1,-0x20(r1)",
    "e_stw r0,0x1C(r1)",
    "e_lwz r0,0x1C(r1)",
]

print("%-34s %s" % ("MNEMONIC", "RESULT"))
print("-" * 60)
ok = []
for line in CANDIDATES:
    try:
        b = bytes(int(x) & 0xFF for x in asm.assembleLine(A(0x118800), line, CTX))
        print("%-34s OK   %s" % (line, b.hex().upper()))
        ok.append(line)
    except Exception as e:
        msg = str(e).split("\n")[-1][:60]
        print("%-34s FAIL %s" % (line, msg))

print("\naccepted: %d/%d" % (len(ok), len(CANDIDATES)))
project.close()
