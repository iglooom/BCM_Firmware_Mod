#!/usr/bin/env python3
"""Read-only continuation of RS_A bit7 through D12/D11/3BA6 shadows."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra; pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
CELLS=[(0x40003D12,7,"RS_A first mirror"),(0x40003D11,7,"conditional second mirror/gate"),(0x40003BA6,7,"downstream verdict/output-region bit")]

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True); prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);L=prog.getListing();rm=prog.getReferenceManager();fm=prog.getFunctionManager();di=DecompInterface();di.openProgram(prog);mon=ConsoleTaskMonitor()
  print("SCOPE read-only all direct refs and reader decompiles for D12.b7 -> D11.b7 -> 3BA6.b7")
  for site,want,label in [(0x6C0F2,0x40003CB1,"source read"),(0x6C108,0x40003D12,"D12 mirror RMW"),(0x6C5FE,0x40003D11,"D11 mirror store"),(0x41392,0x40003D14,"known physical shadow")]:
   i=L.getInstructionAt(A(site));ts={r.getToAddress().getOffset() for r in i.getReferencesFrom()} if i else set();print(("PASS" if want in ts else "FAIL"),label,"0x%06X"%site)
  seen={}
  for cell,bit,label in CELLS:
   refs=sorted(list(rm.getReferencesTo(A(cell))),key=lambda r:r.getFromAddress().getOffset())
   print("\n# CELL 0x%08X bit%d %s refs=%d"%(cell,bit,label,len(refs)))
   for r in refs:
    s=r.getFromAddress().getOffset();f=fm.getFunctionContaining(r.getFromAddress());typ=str(r.getReferenceType())
    if "READ" in typ and f:seen[f.getEntryPoint().getOffset()]=f
    i=L.getInstructionAt(r.getFromAddress()); window=[];cur=i
    for _ in range(2):
     q=L.getInstructionBefore(cur.getAddress()) if cur else None
     if q:cur=q
    for _ in range(8):
     if not cur:break
     window.append("%06X:%s"%(cur.getAddress().getOffset(),cur));cur=L.getInstructionAfter(cur.getAddress())
    print("REF 0x%06X %-5s fn=%s window=%s"%(s,typ,f.getName()+"@%06X"%f.getEntryPoint().getOffset() if f else "UNSWEPT"," | ".join(window)))
  print("\n# READER DECOMPILES %d"%len(seen))
  for e,f in sorted(seen.items()):
   print("\n===== %s @0x%06X ====="%(f.getName(),e))
   comp=[];calls=[];per=[]
   it=L.getInstructions(f.getBody(),True)
   while it.hasNext():
    i=it.next();m=i.getMnemonicString().lower();s=i.getAddress().getOffset()
    if "bctr" in m or "blrl" in m:comp.append(s)
    for r in i.getReferencesFrom():
     t=r.getToAddress().getOffset();rt=r.getReferenceType()
     if rt.isCall() or rt.isJump():
      g=fm.getFunctionAt(r.getToAddress())
      if g:calls.append((s,t,str(rt)))
     if t>=0xC0000000 or (0xFFF00000<=t<=0xFFFFFFFF):per.append((s,t,str(rt)))
   print("CALLS",["%06X->%06X"%(x[0],x[1]) for x in calls],"COMPUTED",["0x%06X"%x for x in comp],"PERIPHERAL",["%06X->%08X"%(x[0],x[1]) for x in per])
   r=di.decompileFunction(f,120,mon);print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "DECOMPILE_FAIL")
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
