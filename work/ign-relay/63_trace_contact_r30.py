#!/usr/bin/env python3
"""Read-only backwards register trace for raw key-contact word in r30."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research";LO=0x42000;HI=0x42E10

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();defs=[]
  i=L.getInstructionAt(A(LO)) or L.getInstructionAfter(A(LO))
  while i and i.getAddress().getOffset()<=HI:
   if i.getNumOperands() and str(i.getDefaultOperandRepresentation(0)).lower()=="r30":defs.append(i)
   i=L.getInstructionAfter(i.getAddress())
  print("R30 DEFINITIONS 0x%X..0x%X count=%d"%(LO,HI,len(defs)))
  for i in defs:
   refs=" ".join("%s->%s"%(r.getReferenceType(),r.getToAddress()) for r in i.getReferencesFrom());f=fm.getFunctionContaining(i.getAddress());print("0x%06X %-35s refs=%s fn=%s"%(i.getAddress().getOffset(),i,refs,f))
  for t in (0x42D88,0x42E10):
   print("\nTARGET",hex(t),"prev",L.getInstructionBefore(A(t)))
   for r in rm.getReferencesTo(A(t)):print(" ",r.getFromAddress(),r.getReferenceType(),L.getInstructionAt(r.getFromAddress()))
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
