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

# Walk callers up from the two dispatchers to find where a channel index is set for programming.
def callers(ea):
    f = fm.getFunctionContaining(A(ea)); out = {}
    for r in rm.getReferencesTo(f.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf: out[cf.getEntryPoint().getOffset()] = cf
    return f, out

for disp in (0x3C4CC, 0x3C48E):
    f, cs = callers(disp)
    print("\n===== callers of dispatcher %s @0x%06X : %d =====" % (f.getName(), disp, len(cs)))
    for cea, cf in list(cs.items())[:30]:
        c = dc(cf)
        # show call lines + any literal index / session hint
        lines = [l.strip() for l in c.splitlines() if f.getName() + "(" in l]
        hint = any(k in c for k in ("0x50", "== 2", "= 2;", "session", "Program", "0x10"))
        print("  <- %s @0x%06X  %s" % (cf.getName(), cea, "[session-ish]" if hint else ""))
        for l in lines[:6]:
            print("        ", l[:100])

# Decode the config table pointer DAT_40004208 (+4 = base, stride 0x20). It is RAM, filled at init.
# Find writers of 0x40004208 to learn the flash template it points to.
print("\n===== writers of DAT_40004208 (channel-config table ptr) =====")
for r in rm.getReferencesTo(A(0x40004208)):
    if r.getReferenceType().isWrite():
        f = fm.getFunctionContaining(r.getFromAddress())
        print("  write @0x%06X in %s" % (r.getFromAddress().getOffset(), f.getName() if f else "?"))
project.close()
import sys; sys.stdout.flush(); os._exit(0)
