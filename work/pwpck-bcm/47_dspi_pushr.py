import os, pyghidra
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
    r = dec.decompileFunction(f, 60, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

for reg, nm in ((0xC3F94034, "DSPI1.PUSHR"), (0xC3F98034, "DSPI2.PUSHR"),
                (0xC3F90034, "DSPI0.PUSHR"), (0xC3F9C034, "DSPI3.PUSHR")):
    fns = set()
    for r in rm.getReferencesTo(A(reg)):
        f = fm.getFunctionContaining(r.getFromAddress())
        if f: fns.add(f)
    if fns: print("%s writers:" % nm, [f.getName() for f in fns])

allf = set()
for base in range(0xC3F94010, 0xC3F94044, 4):
    for r in rm.getReferencesTo(A(base)):
        f = fm.getFunctionContaining(r.getFromAddress())
        if f: allf.add((f, base))
print("\nfuncs touching DSPI1 reg block:", sorted({f.getName() for f, b in allf}))
seen = set()
for f, b in allf:
    ea = f.getEntryPoint().getOffset()
    if ea in seen: continue
    seen.add(ea)
    c = dc(f)
    print("\n#### %s @0x%06X (len %d)" % (f.getName(), ea, len(c)))
    for l in c.splitlines():
        s = l.strip()
        if "c3f94" in s or "PUSHR" in s or "<< " in s or "| 0x" in s:
            print("   ", s[:112])
project.close()
import sys; sys.stdout.flush(); os._exit(0)
