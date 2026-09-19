import os, pyghidra
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
ROOT = "/home/gl/Projects/ford/BCM/Research"
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
af = program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
L = program.getListing()
def show(nm, lo, hi):
    print("\n== %s 0x%06X..0x%06X ==" % (nm, lo, hi))
    for ins in L.getInstructions(AddressSet(A(lo), A(hi)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-14s %s" % (ins.getAddress(), b, ins))
show("FUN_00040ca6 entry (hook site)", 0x40CA6, 0x40CC0)
show("FUN_00042f18 (pad0x65 wrapper)", 0x42F18, 0x42F24)
show("FUN_0003b60a (spi set chan)", 0x3B60A, 0x3B620)
show("FUN_0003b63e (spi clr chan)", 0x3B63E, 0x3B650)
show("FUN_00040c82 (payload calc)", 0x40C82, 0x40C90)
# payload = 4000*0x3c - 1
print("\npayload for 4000:", hex(4000 * 0x3c - 1), " for 800:", hex(800 * 0x3c - 1), " for 0x4b0(1200):", hex(0x4b0 * 0x3c - 1))
project.close()
import sys; sys.stdout.flush(); os._exit(0)
