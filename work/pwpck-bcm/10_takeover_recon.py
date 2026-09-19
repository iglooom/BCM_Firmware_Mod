#!/usr/bin/env python3
"""Read-only: ground the true-takeover levers in the OWNER analysis image.
  - FUN_000B7C0A : PCM-wakeup emitter (holds/clears 0x40003D14/D15 bit7 by ign_code)
  - FUN_0006B5F2 : single writer of Ignition_Status source cell 0x40002F07
  - readers of ign_code 0x40002E3F in the RS module 0x0AC..0x0AF
  - readers of PwPck 0x40002F5A (sustain/teardown machines)
Decompile the two functions; list RS-region ign/PwPck compare sites.
"""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT = "/home/gl/Projects/ford/BCM/Research"
PROJ = os.path.join(ROOT, "ghidra_proj_fullflash")


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()

        def A(x): return af.getAddress(x)

        # refs to the key cells
        for cell, name in ((0x40002E3F, "ign_code"), (0x40002F5A, "PwPck_RXcopy"),
                           (0x40002F07, "IgnStatus_src"),
                           (0x40003D14, "PCMwake_D14"), (0x40003D15, "PCMwake_D15")):
            refs = list(rm.getReferencesTo(A(cell)))
            print("\n### refs to 0x%08X (%s): %d" % (cell, name, len(refs)))
            for r in refs[:40]:
                fa = r.getFromAddress(); f = fm.getFunctionContaining(fa)
                ins = listing.getInstructionAt(fa)
                print("   %06X %-16s %-12s %s" % (fa.getOffset(),
                      f.getName() if f else "UNSWEPT",
                      str(r.getReferenceType()).replace("_", ""),
                      ins.getMnemonicString() if ins else "?"))

        dec = DecompInterface(); dec.openProgram(program); mon = ConsoleTaskMonitor()
        for ea in (0x000B7C0A, 0x0006B5F2):
            f = fm.getFunctionContaining(A(ea))
            print("\n##### decompile 0x%06X (%s)" % (ea, f.getName() if f else "none"))
            if f:
                r = dec.decompileFunction(f, 90, mon)
                if r and r.decompileCompleted():
                    c = r.getDecompiledFunction().getC()
                    print(c[:3500])
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()
