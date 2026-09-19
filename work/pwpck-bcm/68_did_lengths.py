import os, pyghidra, json, re
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
fm = program.getFunctionManager()
dec = DecompInterface(); dec.openProgram(program)
def dc(fa):
    ff = fm.getFunctionContaining(A(fa))
    r = dec.decompileFunction(ff, 60, None)
    return r.getDecompiledFunction().getC() if r.decompileCompleted() else ""

MAP = json.load(open(os.path.join(ROOT, "work/pwpck-bcm/iocontrol_did_map.json")))
# focus: the DIDs that failed with NRC13(>3) or NRC31
FAIL = {0x4133,0x4134,0xC151,0xC159,0xEE16,0xEE18,0xEE64,0xFD81,0x7106,0x7151,0x99A2,0xA193,
        0xA461,0xA463,0xA486, 0x4068,0x406B,0x4070,0x4073,0x4074,0x4075,0x4076,0x4077,0x4078,
        0x4079,0x407B,0x407D,0x407E,0x407F,0x4080,0x4081,0x411D,0xEE0E,0xEE3A,0xEE41,0xEE4E,
        0xEEBF,0xEEC2,0x421D,0x4236,0x4237,0x61BC,0x61BD,0x7157,0x7158}
print("=== per-DID: control-value compares + length hints in handler ===")
for did, idx, hn, cells, hint in MAP:
    if did not in FAIL: continue
    fa = int(hn[4:], 16)
    c = dc(fa)
    # look for param compares: *param_2, param_2[k], == N, and length checks (param_1 == N)
    cmps = []
    for l in c.splitlines():
        s = l.strip()
        if re.search(r'param_2|param_1|\*param', s) and any(op in s for op in ("==", "!=", "< ", "<=", "& ")):
            cmps.append(s[:88])
    print("\nDID 0x%04X %s:" % (did, hn))
    for cm in cmps[:8]:
        print("    ", cm)
project.close()
import sys; sys.stdout.flush(); os._exit(0)
