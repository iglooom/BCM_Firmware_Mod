#!/usr/bin/env python3
"""Read-only closure of RS_A -> D11/D0F -> PG11/PC2/PC3 sequence."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
TARGETS=[0x2A136,0x2A14A,0x2A16A,0x2A19A,0x452A4,0x45302,0x42F58,0x42F60,0x42F68]
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor()
  print("SCOPE RS_A mirror D11.b7 -> D0F.b2 -> native GPIO sequence, read-only")
  for site,want,label in [(0x2A19E,0x40003D11,"source"),(0x2A1B2,0x40003D0F,"copy"),(0x452A8,0x40003D0F,"consumer"),(0x452E0,0x42F68,"PG11 wrapper"),(0x452E6,0x42F60,"PC3 wrapper"),(0x452EC,0x42F58,"PC2 wrapper")]:
   i=L.getInstructionAt(A(site));print("CONTROL",label,"PASS" if i and want in {r.getToAddress().getOffset() for r in i.getReferencesFrom()} else "FAIL")
  for lo,hi,label in [(0x2A130,0x2A1C0,"D11 to D0F copy/getter cluster"),(0x45290,0x45330,"GPIO sequence"),(0x42F50,0x42F70,"wrappers")]:
   print("\n# DISASM",label)
   i=L.getInstructionAt(A(lo)) or L.getInstructionAfter(A(lo))
   while i and i.getAddress().getOffset()<=hi:
    refs=" ".join("0x%X:%s"%(r.getToAddress().getOffset(),r.getReferenceType()) for r in i.getReferencesFrom())
    print("0x%06X %s %-36s %s"%(i.getAddress().getOffset(),"".join("%02X"%(b&255) for b in i.getBytes()),i,refs));i=L.getInstructionAfter(i.getAddress())
  print("\n# PREDECESSORS / REFERENCES")
  for t in TARGETS:
   print("TARGET 0x%06X fn=%s"%(t,(fm.getFunctionAt(A(t)) or fm.getFunctionContaining(A(t))).getName() if (fm.getFunctionAt(A(t)) or fm.getFunctionContaining(A(t))) else "UNSWEPT"))
   for r in rm.getReferencesTo(A(t)):
    s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());print("  from=0x%06X type=%s fn=%s"%(s,r.getReferenceType(),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
   prev=L.getInstructionBefore(A(t)); print("  previous=%s fallthrough=%s"%(prev,"YES" if prev and prev.getFallThrough() and prev.getFallThrough().getOffset()==t else "NO"))
  ents=set()
  for t in TARGETS:
   f=fm.getFunctionAt(A(t)) or fm.getFunctionContaining(A(t))
   if f:ents.add(f.getEntryPoint().getOffset())
   for r in rm.getReferencesTo(A(t)):
    q=fm.getFunctionContaining(r.getFromAddress())
    if q:ents.add(q.getEntryPoint().getOffset())
  print("\n# DECOMPILES")
  for e in sorted(ents):
   f=fm.getFunctionAt(A(e));print("\n===== %s @0x%06X ====="%(f.getName(),e));x=di.decompileFunction(f,120,mon);print(x.getDecompiledFunction().getC() if x and x.decompileCompleted() else "FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
