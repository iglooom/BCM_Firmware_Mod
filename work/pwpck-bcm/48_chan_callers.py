import os, pyghidra
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.address import AddressSet
ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
fm = program.getFunctionManager(); rm = program.getReferenceManager(); L = program.getListing()
dec = DecompInterface(); dec.openProgram(program)
def dc(f):
    r = dec.decompileFunction(f, 60, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

# The generic SPI-expander channel drivers (set/clear an output channel).
DRIVERS = {0x3C88C: "chan_drv_A", 0x3CADC: "chan_drv_B", 0x3592E: "chan_set_simple"}
for ea, nm in DRIVERS.items():
    f = fm.getFunctionContaining(A(ea))
    callers = {}
    for r in rm.getReferencesTo(f.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf:
            callers.setdefault(cf.getEntryPoint().getOffset(), cf)
    print("\n===== %s %s @0x%06X : %d callers =====" % (nm, f.getName(), ea, len(callers)))
    for cea, cf in list(callers.items())[:40]:
        c = dc(cf)
        # print lines that call this driver with a literal channel arg
        calls = [l.strip() for l in c.splitlines() if f.getName() + "(" in l]
        print("  <- %s @0x%06X" % (cf.getName(), cea))
        for cl in calls[:8]:
            print("        ", cl[:100])
project.close()
import sys; sys.stdout.flush(); os._exit(0)
