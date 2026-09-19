#!/usr/bin/env python3
"""Read-only decompile of every producer of input-vector button fields."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra; pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
ENTRIES=(0xAF806,0xAF85C,0xB01BC,0xB04D4,0xB0520,0xB163A,0xB148A,0xB14C4,0xB15AC,0xB182A,0xB1CDA,0xB1D3E)
WINDOWS=((0xAF7F0,0xAF880),(0xB01A0,0xB0220),(0xB04C0,0xB0540),(0xB1620,0xB1670))
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor()
  for lo,hi in WINDOWS:
   print("\nLISTING 0x%06X..0x%06X"%(lo,hi));i=L.getInstructionAt(A(lo)) or L.getInstructionAfter(A(lo))
   while i and i.getAddress().getOffset()<=hi:
    refs="; ".join("%s->%s"%(r.getReferenceType(),r.getToAddress()) for r in i.getReferencesFrom())
    print("0x%06X %-42s %s"%(i.getAddress().getOffset(),str(i),refs));i=L.getInstructionAfter(i.getAddress())
  for e in ENTRIES:
   f=fm.getFunctionAt(A(e))
   print("\n===== requested 0x%06X function=%s containing=%s ====="%(e,f,fm.getFunctionContaining(A(e))))
   if f:
    r=di.decompileFunction(f,120,mon); print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
