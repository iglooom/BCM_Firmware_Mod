#!/usr/bin/env python3
"""Read-only provenance trace for phase source 0x400019C6."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research";CELLS=(0x400019C6,0x4000978A,0x40003C49,0x40007A06)

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor();ents=set()
  for cell in CELLS:
   print("\nCELL 0x%08X"%cell)
   for r in sorted(rm.getReferencesTo(A(cell)),key=lambda x:x.getFromAddress().getOffset()):
    a=r.getFromAddress();f=fm.getFunctionContaining(a);print("  0x%06X %-8s %-40s fn=%s"%(a.getOffset(),"WRITE" if r.getReferenceType().isWrite() else "READ" if r.getReferenceType().isRead() else str(r.getReferenceType()),str(L.getInstructionAt(a)),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
    if f and r.getReferenceType().isWrite():ents.add(f.getEntryPoint().getOffset())
  print("\nWRITER DECOMPILES")
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e));d=di.decompileFunction(f,180,mon);print("\n===== %s @0x%06X ====="%(f.getName(),e));print(d.getDecompiledFunction().getC() if d and d.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
