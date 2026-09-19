#!/usr/bin/env python3
"""Read-only listing around the raw key-input word writer."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  sp=pr.getAddressFactory().getDefaultAddressSpace();ls=pr.getListing();fm=pr.getFunctionManager()
  for lo,hi in [(0x404E0,0x40540),(0x40970,0x409A0),(0x42D20,0x42EA0)]:
   print("\nRANGE 0x%X..0x%X"%(lo,hi));i=ls.getInstructionAt(sp.getAddress(lo)) or ls.getInstructionAfter(sp.getAddress(lo))
   while i and i.getAddress().getOffset()<=hi:
    print("0x%06X %-12s %s"%(i.getAddress().getOffset(),i.getMnemonicString(),i.toString()[len(i.getMnemonicString()):].strip()));i=ls.getInstructionAfter(i.getAddress())
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
