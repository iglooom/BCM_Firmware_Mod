#!/usr/bin/env python3
"""Read-only trace of the ign-supervisor's inherited r28 button pointer."""
import os
import sys
import traceback

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT = "/home/gl/Projects/ford/BCM/Research"
LO, HI = 0x68000, 0x6A7F6


def main():
    project = GhidraProject.openProject(
        os.path.join(ROOT, "ghidra_proj_fullflash"), "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        A = lambda x: af.getAddress(x)
        listing = program.getListing()
        refs = program.getReferenceManager()
        print("SCOPE 0x%06X..0x%06X; definitions/uses of r28 before ign supervisor" %
              (LO, HI))
        print("CONTROL target instruction:", listing.getInstructionAt(A(0x6A7F6)))
        found = []
        ins = listing.getInstructionAt(A(LO)) or listing.getInstructionAfter(A(LO))
        while ins and ins.getAddress().getOffset() <= HI:
            text = str(ins).lower()
            # PPC destination is operand 0 for these defining forms.
            if ("r28" in text or ins.getAddress().getOffset() >= 0x6A760):
                dst = str(ins.getDefaultOperandRepresentation(0)).lower() \
                    if ins.getNumOperands() else ""
                kind = "DEF" if dst == "r28" else "USE/NEAR"
                found.append((ins.getAddress().getOffset(), kind, str(ins)))
            ins = listing.getInstructionAfter(ins.getAddress())
        for addr, kind, text in found:
            print("0x%06X %-8s %s" % (addr, kind, text))
        defs = [(a, t) for a, k, t in found if k == "DEF"]
        print("R28_DEFINITIONS", len(defs))
        for a, t in defs:
            print("  0x%06X %s" % (a, t))
        print("\nFLOW refs into 0x6A7AE / 0x6A7F6")
        for target in (0x6A69A, 0x6A7AE, 0x6A7F6):
            print("target 0x%06X" % target)
            for ref in refs.getReferencesTo(A(target)):
                print("  0x%06X %s" %
                      (ref.getFromAddress().getOffset(), ref.getReferenceType()))
    finally:
        project.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)
