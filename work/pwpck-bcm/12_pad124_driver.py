#!/usr/bin/env python3
"""Decompile the pad-124 (PH12) driver wrapper FUN_00042f50 and enumerate its
callers (CALL/JUMP/fallthrough per rule 19), and back one more level, to find
what RAM bit / logic drives BCM pin 141. Also decompile FUN_00042f4c neighbours
in case the wrapper is a sweep-split tail.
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
WRAP = 0x00042F50


def main():
    project = GhidraProject.openProject(PROJ, "BCM_OwnerFlash", True)
    program = project.openProgram("/", "cflash.bin", True)
    try:
        af = program.getAddressFactory().getDefaultAddressSpace()
        fm = program.getFunctionManager()
        rm = program.getReferenceManager()
        listing = program.getListing()
        dec = DecompInterface(); dec.openProgram(program); mon = ConsoleTaskMonitor()

        def A(x): return af.getAddress(x)

        def decompile(ea, depth=90):
            f = fm.getFunctionContaining(A(ea))
            if not f:
                print("  no function at 0x%06X" % ea); return None
            r = dec.decompileFunction(f, depth, mon)
            if r and r.decompileCompleted():
                return f, r.getDecompiledFunction().getC()
            return f, None

        print("##### pad-124 driver wrapper FUN_00042f50")
        res = decompile(WRAP)
        if res and res[1]:
            print(res[1])

        f = fm.getFunctionContaining(A(WRAP))
        entry = f.getEntryPoint().getOffset() if f else WRAP
        print("\n##### callers of the wrapper (entry 0x%06X) via ReferenceManager" % entry)
        callers = set()
        for a in (entry, WRAP):
            for r in rm.getReferencesTo(A(a)):
                fa = r.getFromAddress(); cf = fm.getFunctionContaining(fa)
                rt = str(r.getReferenceType())
                print("   from 0x%06X %-16s %s" % (fa.getOffset(), cf.getName() if cf else "UNSWEPT", rt))
                if cf: callers.add(cf.getEntryPoint().getOffset())

        for c in sorted(callers):
            print("\n##### caller 0x%06X" % c)
            res = decompile(c, 120)
            if res and res[1]:
                # print only lines around the wrapper call / pin logic
                lines = res[1].splitlines()
                print("\n".join(lines[:80]))
    except Exception:
        traceback.print_exc()
    finally:
        try: project.close()
        except Exception: pass
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)


main()
