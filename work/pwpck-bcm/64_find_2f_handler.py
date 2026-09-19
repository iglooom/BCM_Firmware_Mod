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

# UDS service dispatch: find handler that compares a byte to 0x2F (InputOutputControlByID).
# Also 0x22/0x2E (Read/WriteDataByID) share the DID table. We want the 0x2F handler +
# the DID->handler table it indexes.
cands = []
for f in fm.getFunctions(True):
    c = dc(f)
    if not c: continue
    if ("0x2f" in c or "0x2F" in c) and any(k in c for k in ("0x7f", "0x6f", "0x31", "DID", "did", "== 3", "controlState", "0x22")):
        # score: mentions 0x6f (positive resp to 2F = 0x2F+0x40)
        sc = c.count("0x6f") + c.count("0x2f")
        cands.append((sc, f.getEntryPoint().getOffset(), f.getName(), len(c)))
cands.sort(reverse=True)
print("=== 0x2F (IOControl) handler candidates ===")
for sc, ea, nm, ln in cands[:15]:
    print("  score %d  %s @0x%06X  len %d" % (sc, nm, ea, ln))
project.close()
import sys; sys.stdout.flush(); os._exit(0)
