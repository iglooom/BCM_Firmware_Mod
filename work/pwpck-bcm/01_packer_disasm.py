#!/usr/bin/env python3
"""Read-only: disassemble the generic TX packer around the two acc-fix hook sites in
BCM_C1MCA/flash_merged.bin, confirm displaced instructions + bytes, and show which
register holds the mailbox CS base (mbreg) at each store. Re-derivation per AGENTS rule 1.
"""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj")


def main():
    project = GhidraProject.openProject(PROJ, "BCM_C1MCA", True)
    program = project.openProgram("/", "flash_merged.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        listing = program.getListing()
        fm = program.getFunctionManager()

        def ops(i):
            return " ".join(str(i.getDefaultOperandRepresentation(j))
                            for j in range(i.getNumOperands()))

        for lo, hi, tag in ((0x000FC290, 0x000FC2E0, "HOOK1 site 0xFC2C2"),
                            (0x000FC410, 0x000FC460, "HOOK2 site 0xFC440")):
            f = fm.getFunctionContaining(af.getAddress(lo))
            print("\n===== %s  (func %s) =====" % (tag, f.getName() if f else "NONE"))
            ip = listing.getInstructions(af.getAddress(lo), True)
            while ip.hasNext():
                i = ip.next()
                a = i.getAddress().getOffset()
                if a >= hi:
                    break
                b = " ".join("%02X" % (x & 0xFF) for x in i.getBytes())
                print("  %06X  %-12s %-10s %s" % (a, b, i.getMnemonicString(), ops(i)))
    except Exception:
        traceback.print_exc()
    finally:
        try:
            project.close()
        except Exception:
            pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()
