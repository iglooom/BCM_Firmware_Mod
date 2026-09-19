import os, pyghidra, struct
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
def u32(o): return struct.unpack_from(">I", img, o)[0]
def u16(o): return struct.unpack_from(">H", img, o)[0]

# FUN_00040f2a: the SPI-expander output tick. Full decompile.
f = fm.getFunctionContaining(A(0x40F2A))
r = dec.decompileFunction(f, 60, None)
c = r.getDecompiledFunction().getC() if r.decompileCompleted() else ""
print("==== FUN_00040f2a @0x040F2A (SPI-expander tick) len %d ====" % len(c))
print(c[:2600])

# Decode config table at 0x17050 : stride 0x20 entries (from dispatcher: uVar2<<5).
print("\n==== channel config table @0x17050 (stride 0x20) ====")
base = 0x17050
for i in range(0, 24):
    o = base + i * 0x20
    if o + 0x20 > len(img): break
    row = img[o:o + 0x20]
    # print first 16 bytes hex + a few decoded fields
    print("  ch%2d @0x%06X: %s" % (i, o, row[:16].hex()))
project.close()
import sys; sys.stdout.flush(); os._exit(0)
