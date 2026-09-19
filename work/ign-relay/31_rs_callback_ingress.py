#!/usr/bin/env python3
"""Read-only closure of callback-table block 0x1DB88 containing 0x2A16A."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor()
  ents={0x2A0B2,0x2A16A,0x62156}
  frontier=[0x2A0B2]
  for depth in range(4):
   nxt=[]
   for t in frontier:
    print("TARGET 0x%06X"%t)
    for r in rm.getReferencesTo(A(t)):
     s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());e=f.getEntryPoint().getOffset() if f else None
     print(" from=0x%06X type=%s fn=%s"%(s,r.getReferenceType(),f.getName()+"@%06X"%e if f else "UNSWEPT"))
     if e is not None and e not in ents:ents.add(e);nxt.append(e)
   frontier=nxt
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e)) or fm.getFunctionContaining(A(e));print("\n===== %s @0x%06X ====="%(f.getName(),f.getEntryPoint().getOffset()) if f else "NOFUNC 0x%06X"%e)
   if f:
    x=di.decompileFunction(f,180,mon);print(x.getDecompiledFunction().getC() if x and x.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
