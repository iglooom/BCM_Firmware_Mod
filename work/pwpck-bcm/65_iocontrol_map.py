import os, pyghidra, struct, re, json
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
img = open(os.path.join(ROOT, "work/flash_merged.bin"), "rb").read()
BASE = 0x1FFCC
def did(idx): return struct.unpack_from(">H", img, BASE + idx * 2)[0]

f = fm.getFunctionContaining(A(0xED39A))
r = dec.decompileFunction(f, 200, None)
c = r.getDecompiledFunction().getC() if r.decompileCompleted() else ""
cases = []; cur = None
for l in c.splitlines():
    m = re.search(r'case (0x[0-9a-fA-F]+):|uVar2 == (0x[0-9a-fA-F]+)', l)
    if m: cur = int(m.group(1) or m.group(2), 16)
    m2 = re.search(r'= (FUN_[0-9a-f]+)\(param_2,param_3\)', l)
    if m2 and cur is not None:
        cases.append((cur, m2.group(1))); cur = None

def summarize(handler):
    fa = int(handler[4:], 16)
    ff = fm.getFunctionContaining(A(fa))
    rr = dec.decompileFunction(ff, 60, None)
    cc = rr.getDecompiledFunction().getC() if rr.decompileCompleted() else ""
    # collect RAM cells written (DAT_4000xxxx = ...) and any FUN_ calls (sub-actuators)
    cells = set(re.findall(r'(DAT_4000[0-9a-fA-F]{4}|_DAT_4000[0-9a-fA-F]{4})\s*=', cc))
    calls = set(re.findall(r'(FUN_000[0-9a-f]+)\(', cc))
    # actuator hints: calls to pad HAL / spi / relay servicer
    hint = ""
    for k, lbl in (("b4d2", "GPIO-write"), ("3b60a", "SPI-set"), ("3b63e", "SPI-clr"),
                   ("40ca6", "relay-SM"), ("42f18", "pad0x65"), ("c3f9", "periph")):
        if k in cc: hint += lbl + " "
    return sorted(cells)[:6], hint

print("=== full IOControl DID map (DID idx handler -> writes / hints) ===")
out = []
for idx, h in cases:
    cells, hint = summarize(h)
    d = did(idx)
    out.append((d, idx, h, cells, hint))
    print("  DID 0x%04X idx0x%02X %s  %s  cells=%s" % (d, idx, h, hint, cells))
print("\ntotal IOControl DIDs:", len(cases))
json.dump([(d, idx, h, cells, hint) for d, idx, h, cells, hint in out],
          open(os.path.join(ROOT, "work/pwpck-bcm/iocontrol_did_map.json"), "w"), indent=1)
project.close()
import sys; sys.stdout.flush(); os._exit(0)
