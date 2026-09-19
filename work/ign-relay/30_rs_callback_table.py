#!/usr/bin/env python3
"""Read-only decode of flash callback table containing 0x2A16A."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager()
  print("SCOPE defined-data/table recovery around 0x1DBB0")
  print("CONTROL","PASS" if L.getDataAt(A(0x1DBB0)) and any(r.getToAddress().getOffset()==0x2A16A for r in L.getDataAt(A(0x1DBB0)).getReferencesFrom()) else "FAIL")
  print("# DEFINED DATA")
  d=L.getDefinedData(A(0x1DA00),True)
  while d.hasNext():
   x=d.next();a=x.getAddress().getOffset()
   if a>0x1DD00:break
   refs=["0x%X:%s"%(r.getToAddress().getOffset(),r.getReferenceType()) for r in x.getReferencesFrom()]
   print("0x%06X len=%d type=%s value=%s refs=%s"%(a,x.getLength(),x.getDataType().getName(),x.getValue(),refs))
  print("# REFERENCES TO EVERY 4-BYTE SLOT")
  for a in range(0x1DA00,0x1DD01,4):
   rr=list(rm.getReferencesTo(A(a)))
   if rr:
    print("slot=0x%06X"%a)
    for r in rr:
     s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());print(" from=0x%06X type=%s fn=%s"%(s,r.getReferenceType(),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
