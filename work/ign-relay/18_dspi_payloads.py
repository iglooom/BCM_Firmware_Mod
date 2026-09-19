#!/usr/bin/env python3
"""Read-only DSPI payload/callsite and target-cell bridge detail."""
import os,sys,traceback
from collections import deque
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra; pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"; PROJ=os.path.join(ROOT,"ghidra_proj_fullflash")
CELLS={0x40002E3F:"IGN",0x40003CB1:"RS_CB1",0x40003C1E:"RS_C1E"}; PAY=0x40000072
DSPI_F={0x6E6E,0x71EE,0x110ED2,0x110F22,0x1112E0}

def main():
 p=GhidraProject.openProject(PROJ,"BCM_OwnerFlash",True); prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x)
  fm=prog.getFunctionManager();rm=prog.getReferenceManager();L=prog.getListing();mem=prog.getMemory()
  dec=DecompInterface();dec.openProgram(prog);mon=ConsoleTaskMonitor()
  def fn(x):return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
  def fd(f):return "%s@0x%06X"%(f.getName(),f.getEntryPoint().getOffset()) if f else "UNSWEPT"
  def fmt(i):return "%06X  %-10s %s"%(i.getAddress().getOffset(),i.getMnemonicString()," ".join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands()))) if i else "<none>"
  def dc(ea):
   f=fn(ea);print("\n## %s"%fd(f));r=dec.decompileFunction(f,180,mon) if f else None;print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "FAIL")
  def dump(lo,hi):
   print("\n## LIST 0x%06X..0x%06X"%(lo,hi));it=L.getInstructions(A(lo),True)
   while it.hasNext():
    i=it.next();ea=i.getAddress().getOffset()
    if ea>=hi:break
    print("%s  %s"%("".join("%02X"%(b&255) for b in i.getBytes()),fmt(i)))
  def refs_to(x):
   out=[]
   for r in rm.getReferencesTo(A(x)):
    i=L.getInstructionAt(r.getFromAddress());f=fm.getFunctionContaining(r.getFromAddress())
    out.append((r.getFromAddress().getOffset(),str(r.getReferenceType()),fd(f),fmt(i)))
   return sorted(out)

  print("# PBL DSPI CONFIG TABLE @0x6C80 stride 0x14")
  for n in range(4):
   a=0x6C80+n*0x14;b=bytes((mem.getByte(A(a+j))&255) for j in range(0x14))
   print("rec%d @0x%06X %s u32=%s"%(n,a,b.hex(),["0x%08X"%int.from_bytes(b[j:j+4],"big") for j in range(0,0x14,4)]))

  print("\n# ENTRY PREDECESSORS / POINTER REFS")
  for ea in sorted(DSPI_F):
   i=L.getInstructionAt(A(ea));prev=i.getPrevious() if i else None
   print("entry=0x%06X %s prev=%s refs=%d"%(ea,fd(fn(ea)),fmt(prev),len(refs_to(ea))))
   for x in refs_to(ea):print("  0x%06X %-22s %-38s %s"%x)

  print("\n# PAYLOAD CELL 0x40000072 REFS")
  pr=refs_to(PAY); print("refs=%d"%len(pr))
  pfunc=set()
  for x in pr:
   print("  0x%06X %-22s %-38s %s"%x);f=fn(x[0]);pfunc.add(f.getEntryPoint().getOffset()) if f else None

  print("\n# TARGET-READER -> PAYLOAD-REF FUNCTION PATHS depth<=8")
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
  cache={};rows=[]
  for cell,nm in CELLS.items():
   starts=set()
   for r in rm.getReferencesTo(A(cell)):
    if r.getReferenceType().isRead():
     f=fm.getFunctionContaining(r.getFromAddress())
     if f:starts.add(f.getEntryPoint().getOffset())
   for s in starts:
    q=deque([(s,0,[s])]);seen={s}
    while q:
     cur,d,path=q.popleft()
     if cur in pfunc:rows.append((nm,s,cur,path));continue
     if d>=8:continue
     cache.setdefault(cur,edges(cur))
     for site,nxt in cache[cur]:
      if nxt not in seen:seen.add(nxt);q.append((nxt,d+1,path+[nxt]))
  for r in sorted(rows):print("%s start=0x%06X target=0x%06X path=%s"%(r[0],r[1],r[2],"->".join("%06X"%x for x in r[3])))
  print("rows=%d"%len(rows))

  for lo,hi in [(0x6F60,0x70A0),(0x71EE,0x7288),(0x110EA0,0x110F60),(0x1112C0,0x1113A8)]:dump(lo,hi)
  print("\n# DECOMPILES PBL CALLERS + PAYLOAD REFS")
  for ea in sorted({0x6E00,0x6F70,0x6F98,0x6FCC,0x7054}|pfunc):dc(ea)
  dec.dispose()
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
