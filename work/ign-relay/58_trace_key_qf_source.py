#!/usr/bin/env python3
"""Read-only provenance trace for native Key Position QF cell 0x40002E53."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra; pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"; CELLS=(0x40002E53,0x40003C4A,0x40003C49)
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor();ents=set()
  for c in CELLS:
   rs=sorted(rm.getReferencesTo(A(c)),key=lambda r:r.getFromAddress().getOffset());print("\nCELL 0x%08X refs=%d"%(c,len(rs)))
   for r in rs:
    a=r.getFromAddress();f=fm.getFunctionContaining(a);print("  0x%06X %-8s %-42s fn=%s"%(a.getOffset(),r.getReferenceType(),L.getInstructionAt(a),f));
    if f and (r.getReferenceType().isWrite() or c==0x40002E53):ents.add(f.getEntryPoint().getOffset())
  print("\nWRITER/PROVENANCE DECOMPILES")
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e));r=di.decompileFunction(f,120,mon);print("\n===== %s @0x%06X ====="%(f.getName(),e));print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
