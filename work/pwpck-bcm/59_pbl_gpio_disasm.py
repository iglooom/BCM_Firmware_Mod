import os, pyghidra
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.program.model.address import AddressSet
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger
ROOT = "/home/gl/Projects/ford/BCM/Research"
# fullflash project holds cflash.bin (PBL below 0xC000)
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj_fullflash"), "BCM_OwnerFlash", False)
prog = project.openProgram("/", "cflash.bin", False)
af = prog.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
L = prog.getListing()
ctxreg = prog.getLanguage().getContextBaseRegister(); pc = prog.getProgramContext()
val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))

# disassemble the two PBL GPIO clusters with VLE ctx and dump, looking for GPDO stores
# (base 0xC3F90600 => e_lis rX,0xC3F9 ; addi +0x600.. ; stb). Windows around the hit clusters.
WINS = [(0x7B0, 0x820), (0x6E00, 0x6E80), (0x7280, 0x7320)]
tid = prog.startTransaction("d")
for lo, hi in WINS:
    try:
        pc.setRegisterValue(A(lo), A(hi), val)
        DisassembleCommand(A(lo), AddressSet(A(lo), A(hi)), True).applyTo(prog)
    except Exception as e:
        print("dis", hex(lo), e)
prog.endTransaction(tid, True)
for lo, hi in WINS:
    print("\n==== PBL 0x%06X..0x%06X ====" % (lo, hi))
    for ins in L.getInstructions(AddressSet(A(lo), A(hi)), True):
        b = " ".join("%02X" % (x & 0xFF) for x in ins.getBytes())
        print("  %s %-14s %s" % (ins.getAddress(), b, ins))
project.close()
import sys; sys.stdout.flush(); os._exit(0)
