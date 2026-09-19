#!/usr/bin/env python3
"""Read-only backward fallthrough recovery for 0x2A0B2 composer."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();cur=0x2A0B2;seen=set()
  print("SCOPE backward CALL/JUMP/fallthrough chain from 0x2A0B2")
  for depth in range(60):
   if cur in seen:break
   seen.add(cur);f=fm.getFunctionAt(A(cur)) or fm.getFunctionContaining(A(cur));e=f.getEntryPoint().getOffset() if f else cur
   refs=[]
   for r in rm.getReferencesTo(A(e)):
    if r.getReferenceType().isCall() or r.getReferenceType().isJump(): refs.append((r.getFromAddress().getOffset(),str(r.getReferenceType())))
   prev=L.getInstructionBefore(A(e));ft=prev and prev.getFallThrough() and prev.getFallThrough().getOffset()==e
   print("depth=%d entry=0x%06X fn=%s refs=%s prev=%s fallthrough=%s"%(depth,e,f.getName() if f else "UNSWEPT",refs,prev,ft))
   if refs:
    s=refs[0][0];g=fm.getFunctionContaining(A(s));cur=g.getEntryPoint().getOffset() if g else s
   elif ft:
    g=fm.getFunctionContaining(prev.getAddress());cur=g.getEntryPoint().getOffset() if g else prev.getAddress().getOffset()
   else:break
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
