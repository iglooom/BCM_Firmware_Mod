#!/usr/bin/env python3
"""Read-only decode of generic callback dispatcher receiving table 0x1DB88."""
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
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor();ents={0x22EF6,0x2A0B2}
  for t in [0x22EF6,0x2A0B2]:
   print("TARGET 0x%06X"%t)
   for r in rm.getReferencesTo(A(t)):
    f=fm.getFunctionContaining(r.getFromAddress());e=f.getEntryPoint().getOffset() if f else None;print(" from=0x%06X %s %s"%(r.getFromAddress().getOffset(),r.getReferenceType(),f.getName()+"@%06X"%e if f else "UNSWEPT"));
    if e:ents.add(e)
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e)) or fm.getFunctionContaining(A(e));print("\n===== %s @0x%06X ====="%(f.getName(),f.getEntryPoint().getOffset()) if f else "NOFUNC")
   if f:
    x=di.decompileFunction(f,180,mon);print(x.getDecompiledFunction().getC() if x and x.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
