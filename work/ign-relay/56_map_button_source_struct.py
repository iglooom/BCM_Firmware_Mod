#!/usr/bin/env python3
"""Read-only writer map for the 0x40009788 input-vector structure."""
import os, sys, traceback
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject

ROOT="/home/gl/Projects/ford/BCM/Research"; BASE=0x40009788

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True); pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x); L=pr.getListing(); rm=pr.getReferenceManager(); fm=pr.getFunctionManager()
  print("STRUCT 0x%08X..0x%08X direct/resolved refs"%(BASE,BASE+0x12))
  for off in range(0x13):
   rs=sorted(rm.getReferencesTo(A(BASE+off)),key=lambda r:r.getFromAddress().getOffset())
   if not rs: continue
   print("\nFIELD +0x%02X = 0x%08X refs=%d"%(off,BASE+off,len(rs)))
   for r in rs:
    a=r.getFromAddress(); i=L.getInstructionAt(a); f=fm.getFunctionContaining(a)
    print("  0x%06X %-8s %-38s fn=%s"%(a.getOffset(),str(r.getReferenceType()),str(i),f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"))
  print("\nFULL LISTING 0x0B1B80..0x0B1CDA")
  ins=L.getInstructionAt(A(0xB1B80)) or L.getInstructionAfter(A(0xB1B80))
  while ins and ins.getAddress().getOffset()<=0xB1CDA:
   a=ins.getAddress().getOffset(); refs="; ".join("%s->%s"%(r.getReferenceType(),r.getToAddress()) for r in ins.getReferencesFrom())
   print("0x%06X %-42s %s"%(a,str(ins),refs)); ins=L.getInstructionAfter(ins.getAddress())
  print("\nWRITER CONTEXT for +3 and +1")
  for off in (1,3,9,10,15,16,18):
   for r in sorted(rm.getReferencesTo(A(BASE+off)),key=lambda x:x.getFromAddress().getOffset()):
    if not r.getReferenceType().isWrite(): continue
    a=r.getFromAddress(); print("\nfield +0x%X writer 0x%06X"%(off,a.getOffset()))
    x=L.getInstructionBefore(L.getInstructionBefore(L.getInstructionBefore(a).getAddress()).getAddress())
    for _ in range(8):
     if x is None: break
     print("  0x%06X %s"%(x.getAddress().getOffset(),x)); x=L.getInstructionAfter(x.getAddress())
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
