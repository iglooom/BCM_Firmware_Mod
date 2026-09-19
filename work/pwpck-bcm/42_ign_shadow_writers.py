#!/usr/bin/env python3
"""Which FUN_00041350-driven pad is the Ignition Relay? Each pad = a bit of shadow
bytes 0x40003d14/d16/d11/d0f. Find the writers of those shadow bytes and the
bit each sets as a function of ignition/power-mode, to identify the ign-relay bit->pad.
"""
import os, pyghidra, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface

ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
fm = program.getFunctionManager(); rm = program.getReferenceManager()
dec = DecompInterface(); dec.openProgram(program)
def dc(f):
    r = dec.decompileFunction(f, 40, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

# pad<->shadow-bit map from FUN_00041350
PADMAP = """pad9=d16.5 pad36=d16.1 pad44=d14.0 pad67=d0f.4 pad90=d16.7 pad98=d16.3
pad126=d16.0 pad132=d14.2 pad133=d14.3 pad134=d11.4 pad137=d16.6 pad138=d14.1
pad145=d14.6 pad148=d16.4"""
print("pad<->shadow map:", PADMAP.replace("\n"," "))

for cell in (0x40003d14, 0x40003d16, 0x40003d11, 0x40003d0f):
    print("\n===== writers of DAT_%08X =====" % cell)
    wr = set()
    for r in rm.getReferencesTo(A(cell)):
        if r.getReferenceType().isWrite():
            f = fm.getFunctionContaining(r.getFromAddress())
            if f: wr.add(f)
    for f in wr:
        c = dc(f)
        print("\n-- %s @0x%06X --" % (f.getName(), f.getEntryPoint().getOffset()))
        for line in c.splitlines():
            s = line.strip()
            nm = "DAT_%08X" % cell
            if nm in s and ("=" in s):
                print("    ", s[:110])

project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
