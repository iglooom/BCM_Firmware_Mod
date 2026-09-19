#!/usr/bin/env python3
"""Read-only DSPI true-entry caller context and target-path closure."""
import os,sys,traceback
from collections import deque
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"; CELLS={0x40002E3F:"IGN",0x40003CB1:"RS_CB1",0x40003C1E:"RS_C1E"}
TARGETS={0x6F70:"PBL_DSPI1_PCS0_xfer",0x6F98:"PBL_DSPI1_read",0x6FCC:"PBL_DSPI0_SBC_cfg",0x110EC8:"APP_DSPI1_PCS0_xfer",0x1112CA:"APP_DSPI1_PCS2_seq"}

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);fm=prog.getFunctionManager();rm=prog.getReferenceManager();L=prog.getListing();dec=DecompInterface();dec.openProgram(prog);mon=ConsoleTaskMonitor()
  def fn(x):return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
  def fd(f):return "%s@0x%06X"%(f.getName(),f.getEntryPoint().getOffset()) if f else "UNSWEPT"
  def edges(ent):
   f=fm.getFunctionAt(A(ent));ans=[]
   if not f:return ans
   it=L.getInstructions(f.getBody(),True)
   while it.hasNext():
    i=it.next()
    for r in i.getReferencesFrom():
     if r.getReferenceType().isCall() or r.getReferenceType().isJump():
      g=fm.getFunctionAt(r.getToAddress())
      if g:ans.append((i.getAddress().getOffset(),g.getEntryPoint().getOffset()))
   return ans
  def dc(x):
   f=fn(x);print("\n## %s"%fd(f));r=dec.decompileFunction(f,180,mon) if f else None;print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "FAIL")
  print("# TRUE DSPI ENTRY CALLERS")
  context=set(TARGETS)
  for t,nm in TARGETS.items():
   print("%s 0x%06X %s"%(nm,t,fd(fn(t))))
   for r in rm.getReferencesTo(A(t)):
    if r.getReferenceType().isCall() or r.getReferenceType().isJump():
     f=fm.getFunctionContaining(r.getFromAddress());print("  call=0x%06X type=%s from=%s"%(r.getFromAddress().getOffset(),r.getReferenceType(),fd(f)))
     if f:context.add(f.getEntryPoint().getOffset())
  print("\n# TARGET READER -> TRUE DSPI PATHS depth<=12")
  cache={};rows=[];holes=set()
  for cell,nm in CELLS.items():
   starts=set()
   for r in rm.getReferencesTo(A(cell)):
    if r.getReferenceType().isRead():
     f=fm.getFunctionContaining(r.getFromAddress())
     if f:starts.add(f.getEntryPoint().getOffset())
   for s in starts:
    q=deque([(s,0,[s])]);seen={s}
    while q:
     cur,d,path=q.popleft();f=fm.getFunctionAt(A(cur))
     if d>=12:continue
     if f:
      it=L.getInstructions(f.getBody(),True)
      while it.hasNext():
       i=it.next()
       if "bctr" in i.getMnemonicString().lower():holes.add((nm,cur,i.getAddress().getOffset()))
     cache.setdefault(cur,edges(cur))
     for site,nxt in cache[cur]:
      np=path+[nxt]
      if nxt in TARGETS:rows.append((nm,s,site,nxt,np))
      if nxt not in seen:seen.add(nxt);q.append((nxt,d+1,np))
  for r in sorted(rows):print("%s reader=0x%06X site=0x%06X tgt=%s path=%s"%(r[0],r[1],r[2],TARGETS[r[3]],"->".join("%06X"%x for x in r[4])))
  print("rows=%d computed_call_holes_in_reachable_functions=%d"%(len(rows),len(holes)))
  print("\n# CONTEXT DECOMPILES")
  for x in sorted(context|{0x110F9C,0x11144E}):dc(x)
  dec.dispose()
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
