import os, pyghidra, struct, re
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
    r = dec.decompileFunction(f, 80, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

# The SBC channel primitives. FUN_0003c88c=set bit, FUN_0003cadc=clear/init, FUN_0003592e=set simple,
# FUN_0003b60a=arm-with-timeout, FUN_0003b63e=clear, FUN_0003b65c=service.
# But the REAL dispatch was FUN_0003c4cc(&DAT_00017050) tick + FUN_0003c48e. Channels are addressed
# by index into the 0x17050 config table (stride 0x20). Let me enumerate all callers of the
# per-channel set/clear helpers and extract literal channel numbers.
PRIMS = {0x3b60a:"chan_set(chan,timeout)", 0x3b63e:"chan_clr(chan)", 0x3b65c:"chan_svc(chan)",
         0x3592e:"chan_setsimple(chan)"}
for ea, nm in PRIMS.items():
    f = fm.getFunctionContaining(A(ea))
    callers = {}
    for r in rm.getReferencesTo(f.getEntryPoint()):
        cf = fm.getFunctionContaining(r.getFromAddress())
        if cf: callers.setdefault(cf.getEntryPoint().getOffset(), cf)
    print("\n==== %s  (%s) : %d callers ====" % (nm, f.getName(), len(callers)))
    for cea, cf in callers.items():
        c = dc(cf)
        calls = [l.strip() for l in c.splitlines() if f.getName() + "(" in l]
        # extract literal first-arg channel numbers
        chans = set()
        for cl in calls:
            m = re.search(re.escape(f.getName()) + r"\(([^,\)]+)", cl)
            if m:
                a = m.group(1).strip()
                if a.startswith("0x") or a.isdigit():
                    chans.add(a)
        print("  <- %s @0x%06X  channels=%s" % (cf.getName(), cea, sorted(chans) if chans else "[var]"))
        for cl in calls[:4]:
            print("       ", cl[:90])
project.close()
import sys; sys.stdout.flush(); os._exit(0)
