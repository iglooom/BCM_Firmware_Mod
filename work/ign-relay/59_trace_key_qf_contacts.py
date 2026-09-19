#!/usr/bin/env python3
"""Read-only trace of the two raw bits feeding Key Position Signal QF."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research";CELL=0x40003D73
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor();ents=set()
  rs=sorted(rm.getReferencesTo(A(CELL)),key=lambda r:r.getFromAddress().getOffset());print("CELL 0x%08X refs=%d"%(CELL,len(rs)))
  for r in rs:
   a=r.getFromAddress();f=fm.getFunctionContaining(a);print("0x%06X %-8s %-42s fn=%s"%(a.getOffset(),r.getReferenceType(),L.getInstructionAt(a),f))
   if f and r.getReferenceType().isWrite():ents.add(f.getEntryPoint().getOffset())
  print("WRITER DECOMPILES")
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e));d=di.decompileFunction(f,120,mon);print("\n===== %s @0x%06X ====="%(f.getName(),e));print(d.getDecompiledFunction().getC() if d and d.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
