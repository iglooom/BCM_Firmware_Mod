#!/usr/bin/env python3
"""Read-only closure of DSPI split entries, tables, and command builders."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
CANDS=[0x110EC8,0x110ED2,0x110F22,0x1112CA,0x1112E0]

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);fm=prog.getFunctionManager();rm=prog.getReferenceManager();L=prog.getListing();mem=prog.getMemory()
  dec=DecompInterface();dec.openProgram(prog);mon=ConsoleTaskMonitor()
  def fn(x):return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
  def fd(f):return "%s@0x%06X"%(f.getName(),f.getEntryPoint().getOffset()) if f else "UNSWEPT"
  def refs(x):
   z=[]
   for r in rm.getReferencesTo(A(x)):
    f=fm.getFunctionContaining(r.getFromAddress());z.append((r.getFromAddress().getOffset(),str(r.getReferenceType()),fd(f)))
   return sorted(z)
  def dc(x):
   f=fn(x);print("\n## DECOMP request=0x%06X owner=%s"%(x,fd(f)))
   if f:
    r=dec.decompileFunction(f,180,mon);print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "FAIL")
  print("# CANDIDATE ENTRY REFERENCES + VLE POINTER BYTE SEARCH")
  blocks=list(mem.getBlocks())
  for x in CANDS:
   print("candidate 0x%06X owner=%s refs=%s"%(x,fd(fn(x)),refs(x)))
   for val in (x,x|1):
    pat=bytes([(val>>24)&255,(val>>16)&255,(val>>8)&255,val&255]);hits=[]
    for b in blocks:
     if not b.isInitialized():continue
     cur=b.getStart()
     while True:
      h=mem.findBytes(cur,b.getEnd(),pat,None,True,None)
      if h is None:break
      hits.append(h.getOffset());cur=h.add(1)
    print("  raw 0x%08X hits=%s"%(val,["0x%06X"%h for h in hits]))
  print("\n# COMMAND BUILDERS")
  for x in [0x7014,0x7034,0x7054,0x7082,0x6FCC,0x6E00]:dc(x)
  print("\n# SPLIT OWNER DECOMPILES")
  for x in CANDS:dc(x)
  print("\n# CALLERS/REFS TO COMMAND BUILDERS")
  for x in [0x7014,0x7034,0x7054,0x7082]:print("0x%06X %s refs=%s"%(x,fd(fn(x)),refs(fn(x).getEntryPoint().getOffset()) if fn(x) else []))
  dec.dispose()
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
