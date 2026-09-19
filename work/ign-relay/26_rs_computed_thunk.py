#!/usr/bin/env python3
"""Read-only closure of the sole RS-pair computed-call hole at 0x10DF76."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager()
  print("SCOPE sole unresolved computed call from RS_B depth-12 graph: trampoline 0x10DF6A / se_blrl 0x10DF76")
  print("CONTROL direct call reference to thunk from known site 0x3B60C:","PASS" if any(r.getToAddress().getOffset()==0x10DF6A for r in L.getInstructionAt(A(0x3B60C)).getReferencesFrom()) else "FAIL")
  print("# THUNK")
  i=L.getInstructionAt(A(0x10DF6A))
  while i and i.getAddress().getOffset()<=0x10DF82:
   print("0x%06X %s %s"%(i.getAddress().getOffset(),"".join("%02X"%(b&255) for b in i.getBytes()),i));i=L.getInstructionAfter(i.getAddress())
  refs=sorted(list(rm.getReferencesTo(A(0x10DF6A))),key=lambda r:r.getFromAddress().getOffset())
  print("# DIRECT CALLERS count=%d"%len(refs))
  bad=0
  for r in refs:
   s=r.getFromAddress().getOffset();i=L.getInstructionAt(r.getFromAddress());fall=i.getFallThrough().getOffset() if i and i.getFallThrough() else None; nxt=L.getInstructionAfter(i.getAddress()) if i else None
   # e_bl sets LR to the fallthrough; thunk copies LR then se_blrl calls LR.
   print("site=0x%06X type=%s fallthrough=%s next=%s fn=%s"%(s,r.getReferenceType(),"0x%06X"%fall if fall is not None else "-",str(nxt) if nxt else "-",fm.getFunctionContaining(r.getFromAddress()).getName() if fm.getFunctionContaining(r.getFromAddress()) else "UNSWEPT"))
   if fall is None:bad+=1
  print("VERDICT continuation_targets=%d missing_fallthrough=%d"%(len(refs)-bad,bad))
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
