#!/usr/bin/env python3
"""Classify resolved vs unresolved computed calls in target-reader DSPI walk."""
import os,sys,traceback
from collections import deque,defaultdict
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research";CELLS={0x40002E3F:"IGN",0x40003CB1:"RS_CB1",0x40003C1E:"RS_C1E"}
TARGETS={0x6F70,0x6F98,0x6FCC,0x110EC8,0x1112CA};DEPTH=12

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);fm=prog.getFunctionManager();rm=prog.getReferenceManager();L=prog.getListing()
  def edges(ent):
   f=fm.getFunctionAt(A(ent));ans=[]
   if not f:return ans
   it=L.getInstructions(f.getBody(),True)
   while it.hasNext():
    i=it.next()
    for r in i.getReferencesFrom():
     if r.getReferenceType().isCall() or r.getReferenceType().isJump():
      g=fm.getFunctionAt(r.getToAddress())
      if g:ans.append((i.getAddress().getOffset(),g.getEntryPoint().getOffset(),str(r.getReferenceType())))
   return ans
  cache={};all_unres={};all_res={}
  for cell,nm in CELLS.items():
   starts=set()
   for r in rm.getReferencesTo(A(cell)):
    if r.getReferenceType().isRead():
     f=fm.getFunctionContaining(r.getFromAddress())
     if f:starts.add(f.getEntryPoint().getOffset())
   reach=set(starts);q=deque((s,0) for s in starts)
   while q:
    cur,d=q.popleft()
    if d>=DEPTH:continue
    cache.setdefault(cur,edges(cur))
    for _,nxt,_ in cache[cur]:
     if nxt not in reach:reach.add(nxt);q.append((nxt,d+1))
   comp=resolved=unresolved=0; dests=defaultdict(set); un=[]
   for ent in reach:
    f=fm.getFunctionAt(A(ent))
    if not f:continue
    it=L.getInstructions(f.getBody(),True)
    while it.hasNext():
     i=it.next();m=i.getMnemonicString().lower()
     if "bctr" not in m and "blrl" not in m:continue
     comp+=1; ds=[]
     for r in i.getReferencesFrom():
      if r.getReferenceType().isCall() or r.getReferenceType().isJump():
       g=fm.getFunctionAt(r.getToAddress())
       if g:ds.append(g.getEntryPoint().getOffset())
     if ds:
      resolved+=1
      for x in ds:dests[i.getAddress().getOffset()].add(x)
     else:unresolved+=1;un.append((ent,i.getAddress().getOffset()))
   print("%s starts=%d reachable_unique=%d depth<=%d computed_sites=%d resolved=%d unresolved=%d target_dests=%d"%(nm,len(starts),len(reach),DEPTH,comp,resolved,unresolved,sum(1 for v in dests.values() if v&TARGETS)))
   print("  unresolved_sites="+",".join("%06X:%06X"%x for x in sorted(un)))
  # positive control: known table/pointer-resolved computed calls to PBL SPI reader
  ctl=[]
  for r in rm.getReferencesTo(A(0x6F98)):
   if str(r.getReferenceType())=="COMPUTED_CALL":ctl.append(r.getFromAddress().getOffset())
  print("CONTROL computed-call resolution -> PBL_spi_read_reg@0x6F98: %s sites=%s"%("PASS" if ctl else "FAIL",["0x%06X"%x for x in sorted(ctl)]))
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
