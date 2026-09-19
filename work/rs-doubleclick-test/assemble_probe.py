#!/usr/bin/env python3
"""Assemble the two VLE instructions for the RS double-click test."""
import os
import sys
import traceback

import jpype
import pyghidra

ROOT = "/home/gl/Projects/ford/BCM/Research"
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"


def main():
    pyghidra.start()
    from ghidra.base.project import GhidraProject
    from ghidra.app.plugin.assembler import Assemblers
    from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock

    project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj_fullflash"),
                                        "BCM_OwnerFlash", True)
    try:
        program = project.openProgram("/", "cflash.bin", True)
        af = program.getAddressFactory().getDefaultAddressSpace()
        asm = Assemblers.getAssembler(program.getLanguage())
        jb = jpype.JArray(jpype.JByte)
        context = AssemblyPatternBlock.fromBytes(0, jb([0x20, 0, 0, 0]))
        for address, text in ((0x0ADF62, "se_cmpi r0,0x8"),
                              (0x0ADF92, "se_li r0,0x2")):
            raw = bytes(int(x) & 0xFF for x in
                        asm.assembleLine(af.getAddress(address), text, context))
            print("0x%06X %s %s" % (address, raw.hex().upper(), text))
    finally:
        project.close()


try:
    main()
except Exception:
    traceback.print_exc()
    sys.exit(1)
