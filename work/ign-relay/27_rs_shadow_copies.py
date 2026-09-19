#!/usr/bin/env python3
"""Read-only census of transitive copy destinations from RS_A shadow D11.b7."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"; CELLS=[(0x40003D0F,2,"D11.b7 copy at 0x2A19E"),(0x40003C61,0,"D11.b7 copy at 0xF1A80/0xF34E2")]
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=pr.getListing();rm=pr.getReferenceManager();fm=pr.getFunctionManager();di=DecompInterface();di.openProgram(pr);mon=ConsoleTaskMonitor()
  for site,want in [(0x2A1B2,0x40003D0F),(0xF1A94,0x40003C61),(0x413D6,0x3B4D2)]:
   i=L.getInstructionAt(A(site)); print("CONTROL",hex(site),"PASS" if i and want in {r.getToAddress().getOffset() for r in i.getReferencesFrom()} else "FAIL")
  seen={}
  for cell,bit,label in CELLS:
   refs=sorted(list(rm.getReferencesTo(A(cell))),key=lambda r:r.getFromAddress().getOffset()); print("\nCELL 0x%08X bit%d %s refs=%d"%(cell,bit,label,len(refs)))
   for r in refs:
    s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());typ=str(r.getReferenceType());i=L.getInstructionAt(r.getFromAddress());cur=i
    if "READ" in typ and f:seen[f.getEntryPoint().getOffset()]=f
    win=[]
    for _ in range(8):
     if not cur:break
     win.append("%06X:%s"%(cur.getAddress().getOffset(),cur));cur=L.getInstructionAfter(cur.getAddress())
    print("REF 0x%06X %s fn=%s | %s"%(s,typ,f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"," | ".join(win)))
  print("\nREADERS",len(seen))
  for e,f in sorted(seen.items()):
   print("\n===== %s @0x%06X ====="%(f.getName(),e));comp=[];calls=[];per=[]
   it=L.getInstructions(f.getBody(),True)
   while it.hasNext():
    i=it.next();m=i.getMnemonicString().lower();s=i.getAddress().getOffset()
    if "bctr" in m or "blrl" in m:comp.append(s)
    for r in i.getReferencesFrom():
     t=r.getToAddress().getOffset();rt=r.getReferenceType()
     if rt.isCall() or rt.isJump():
      g=fm.getFunctionAt(r.getToAddress());
      if g:calls.append((s,t))
     if t>=0xC0000000:per.append((s,t))
   print("CALLS",["%06X->%06X"%x for x in calls],"COMPUTED",comp,"PERIPHERAL",per)
   x=di.decompileFunction(f,120,mon);print(x.getDecompiledFunction().getC() if x and x.decompileCompleted() else "DECOMPILE_FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
