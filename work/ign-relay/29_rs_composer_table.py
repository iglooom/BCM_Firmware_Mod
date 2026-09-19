#!/usr/bin/env python3
"""Read-only recovery of table edge into D11.b7 -> D0F.b2 composer."""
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
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();mem=pr.getMemory();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor()
  print("SCOPE table/computed-call edge for function pointer stored at flash 0x1DBB0 -> 0x2A16A")
  print("CONTROL pointer ref PASS" if any(r.getToAddress().getOffset()==0x2A16A for r in L.getDataAt(A(0x1DBB0)).getReferencesFrom()) else "CONTROL pointer ref FAIL")
  b=bytearray(0x100);mem.getBytes(A(0x1DB60),b);print("TABLE_HEX 0x1DB60..0x1DC5F",b.hex())
  for t in [0x1DBA0,0x1DBA4,0x1DBA8,0x1DBAC,0x1DBB0,0x1DBB4,0x1DBB8,0x1DBBC,0x233EE,0x2A16A,0x45274]:
   print("\nTARGET 0x%06X"%t)
   for r in rm.getReferencesTo(A(t)):
    s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());i=L.getInstructionAt(r.getFromAddress());print(" from=0x%06X type=%s fn=%s ins=%s"%(s,r.getReferenceType(),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT",i))
  for lo,hi in [(0x233D0,0x23430),(0x1DB80,0x1DBD0)]:
   print("\nLISTING 0x%06X..0x%06X"%(lo,hi));i=L.getInstructionAt(A(lo)) or L.getInstructionAfter(A(lo))
   while i and i.getAddress().getOffset()<=hi:print("0x%06X %s"%(i.getAddress().getOffset(),i));i=L.getInstructionAfter(i.getAddress())
  ents={0x233EE,0x2A16A,0x45274,0x44A04}
  for r in rm.getReferencesTo(A(0x233EE)):
   f=fm.getFunctionContaining(r.getFromAddress());
   if f:ents.add(f.getEntryPoint().getOffset())
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e)) or fm.getFunctionContaining(A(e));print("\n===== %s @0x%06X ====="%(f.getName(),f.getEntryPoint().getOffset()) if f else "NOFUNC 0x%06X"%e)
   if f:
    x=di.decompileFunction(f,120,mon);print(x.getDecompiledFunction().getC() if x and x.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
