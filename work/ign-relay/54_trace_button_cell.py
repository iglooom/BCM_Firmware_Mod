#!/usr/bin/env python3
"""Read-only producer/consumer trace for decoded button cell 0x40003BAC."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research";CELL=0x40003BAC

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor();ents=set()
  refs=sorted(rm.getReferencesTo(A(CELL)),key=lambda r:r.getFromAddress().getOffset())
  callers=sorted(rm.getReferencesTo(A(0x0B1CC6)),key=lambda r:r.getFromAddress().getOffset())
  print("SCOPE cell=0x%08X refs=%d"%(CELL,len(refs)))
  print("CALLERS of FUN_000B1CC6")
  for r in callers:
   a=r.getFromAddress();i=L.getInstructionAt(a);f=fm.getFunctionContaining(a)
   print("  0x%06X %-18s %-40s fn=%s"%(a.getOffset(),str(r.getReferenceType()),str(i),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
   if f:ents.add(f.getEntryPoint().getOffset())
  for r in refs:
   a=r.getFromAddress();i=L.getInstructionAt(a);f=fm.getFunctionContaining(a)
   print("0x%06X %-18s %-40s fn=%s"%(a.getOffset(),str(r.getReferenceType()),str(i),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
   if f:ents.add(f.getEntryPoint().getOffset())
  print("\nDECOMPILES")
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e));res=di.decompileFunction(f,120,mon)
   print("\n===== %s @0x%06X ====="%(f.getName(),e));print(res.getDecompiledFunction().getC() if res and res.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
