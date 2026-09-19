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

# SPI expander channel primitives (set/clear an output channel by number)
PRIMS = {0x3B60A: "spi_set_chan", 0x3C5C2: "spi_c5c2", 0x3C5F6: "spi_c5f6",
         0x3C6FA: "spi_c6fa", 0x3592E: "spi_set_simple"}
names = {}
for ea in PRIMS:
    names[ea] = fm.getFunctionContaining(A(ea)).getName()

# For each primitive, list callers; flag callers that also test session / build 0x50 / prog.
for ea, nm in PRIMS.items():
    f = fm.getFunctionContaining(A(ea))
    callers = {}
    for r in rm.getReferencesTo(f.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf: callers[cf.getEntryPoint().getOffset()] = cf
    for cea, cf in callers.items():
        c = dc(cf)
        sess = any(k in c for k in ("0x50", "session", "== 2", "!= 2", "Program",
                                    "0x10,", "diagnostic", "0x40001a9e", "0x28"))
        if sess:
            calls = [l.strip() for l in c.splitlines() if f.getName() + "(" in l]
            print("\n#### %s calls %s @0x%06X  [SESSION-GATED]" % (cf.getName(), nm, cea))
            for cl in calls[:10]:
                print("     ", cl[:100])
            # show the session tests too
            for l in c.splitlines():
                s = l.strip()
                if any(k in s for k in ("== 2", "!= 2", "0x40001a9e", "session", "0x50", "prog")):
                    print("      ?", s[:100])
project.close()
import sys; sys.stdout.flush(); os._exit(0)
