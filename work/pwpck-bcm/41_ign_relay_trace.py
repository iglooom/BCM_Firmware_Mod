#!/usr/bin/env python3
"""Find the Ignition Relay output: which pad WRITE is driven by the ignition /
power-mode shadow. Two arms:
 (A) For each write wrapper, list its callers and decompile each caller, printing
     the argument expression passed to the wrapper (the drive source).
 (B) Whole-function scan: decompile every function that references the ign/pmode
     shadow cells (DAT_40003d14, DAT_40003d16, ign_code 0x40002e3f, pmode 0x40001d85)
     and contains a pad write, print the pad + gating expression.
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

WRAPPERS = {
 0x042f50:"pad124_PH12", 0x042f58:"pad34", 0x042f60:"pad35", 0x042f30:"pad62_inv",
 0x042f3c:"pad63_inv", 0x042f7e:"pad64", 0x042f48:"pad71", 0x042f20:"pad77",
 0x042f18:"pad101", 0x042f68:"pad107", 0x042f08:"pad109", 0x042f10:"pad120",
 0x042ef0:"pad123_inv", 0x042efc:"pad125_inv", 0x042f70:"pad1", 0x041346:"pad144",
}

def dc(f):
    r = dec.decompileFunction(f, 30, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

print("=== (A) callers of each pad-write wrapper + drive expression ===")
for addr, name in sorted(WRAPPERS.items()):
    wf = fm.getFunctionContaining(A(addr))
    if not wf: continue
    callers = set()
    for r in rm.getReferencesTo(wf.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf: callers.add(cf)
    for cf in callers:
        c = dc(cf)
        for line in c.splitlines():
            s = line.strip()
            if wf.getName() in s and "(" in s:
                print("  %-14s <- %s : %s" % (name, cf.getName(), s[:90]))

print("\n=== (B) functions touching ign/pmode shadow AND writing a pad ===")
SHADOWS = ["DAT_40003d14", "DAT_40003d16", "DAT_40003d15", "0x40002e3f", "DAT_40001d85",
           "ign", "PwPck", "power_mode", "40003d14", "40003d16"]
seen = set()
for f in fm.getFunctions(True):
    c = dc(f)
    if not c: continue
    if any(s in c for s in SHADOWS) and ("FUN_0003b4d2" in c or any(w in c for w in
            ("FUN_00042f","FUN_00041346"))):
        if f.getEntryPoint().getOffset() in seen: continue
        seen.add(f.getEntryPoint().getOffset())
        # print lines with pad writes near shadow refs
        print("\n-- %s @0x%06X --" % (f.getName(), f.getEntryPoint().getOffset()))
        for line in c.splitlines():
            s = line.strip()
            if ("FUN_0003b4d2" in s or "FUN_00042f" in s or "FUN_00041346" in s) and "(" in s:
                print("    W:", s[:100])

project.close()
import sys; sys.stdout.flush(); sys.stderr.flush(); os._exit(0)
