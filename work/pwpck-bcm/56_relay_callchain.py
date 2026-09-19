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

def upchain(ea, depth, seen=None, pre=""):
    if seen is None: seen = set()
    f = fm.getFunctionContaining(A(ea))
    if not f or f.getEntryPoint().getOffset() in seen: 
        print(pre + "(cycle/none)"); return
    seen.add(f.getEntryPoint().getOffset())
    callers = set()
    for r in rm.getReferencesTo(f.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf: callers.add(cf.getEntryPoint().getOffset())
    print("%s%s @0x%06X  <- %d callers %s" % (pre, f.getName(), f.getEntryPoint().getOffset(),
          len(callers), [hex(x) for x in list(callers)[:6]]))
    if depth > 0:
        for c in list(callers)[:3]:
            upchain(c, depth - 1, seen, pre + "   ")

print("=== call chain up from FUN_00040ca6 (relay servicer) ===")
upchain(0x40CA6, 5)

# Is FUN_00040698 (its caller) in a periodic task table? check its callers + whether reached by
# a scheduler. Also check: is FUN_00040ca6 gated by a call only inside session handling?
print("\n=== FUN_00040698 body (does it always call 40ca6?) ===")
f = fm.getFunctionContaining(A(0x40698))
c = dc(f)
print(c[:1800])
project.close()
import sys; sys.stdout.flush(); os._exit(0)
