#!/usr/bin/env python3
"""Read-only DSPI/SBC trace in ghidra_proj_fullflash/BCM_OwnerFlash.

Enumerates real DSPI register users, decompiles transmitters, traces target-cell
readers to them through resolved calls, and enumerates direct/data/computed-call
references.  Does not modify the Ghidra project.
"""
import os, sys, traceback
from collections import defaultdict, deque
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra
pyghidra.start()
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

ROOT="/home/gl/Projects/ford/BCM/Research"
PROJ=os.path.join(ROOT,"ghidra_proj_fullflash")
CELLS={0x40002E3F:"IGN",0x40003CB1:"RS_CB1",0x40003C1E:"RS_C1E"}
DSPI={0xFFF90000:"DSPI0",0xFFF94000:"DSPI1",0xFFF98000:"DSPI2"}
REGS={0x00:"MCR",0x08:"TCR",0x0C:"CTAR0",0x10:"CTAR1",0x14:"CTAR2",0x18:"CTAR3",0x2C:"SR",0x30:"RSER",0x34:"PUSHR",0x38:"POPR"}
KNOWN=[0x6E6E,0x71EE,0x110ED2,0x110F22,0x1112E0]
MAX_DEPTH=8

def main():
 p=GhidraProject.openProject(PROJ,"BCM_OwnerFlash",True); prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x)
  fm=prog.getFunctionManager(); rm=prog.getReferenceManager(); L=prog.getListing()
  dec=DecompInterface(); dec.openProgram(prog); mon=ConsoleTaskMonitor()
  def f_at(x): return fm.getFunctionAt(A(x)) or fm.getFunctionContaining(A(x))
  def fd(f): return "%s@0x%06X"%(f.getName(),f.getEntryPoint().getOffset()) if f else "UNSWEPT"
  def fmt(i): return ("%s  %-10s %s"%("".join("%02X"%(b&255) for b in i.getBytes()),i.getMnemonicString()," ".join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())))) if i else "<none>"
  def out(f):
   ans=[]
   if not f:return ans
   it=L.getInstructions(f.getBody(),True)
   while it.hasNext():
    i=it.next()
    for r in i.getReferencesFrom():
     if r.getReferenceType().isCall() or r.getReferenceType().isJump():
      g=fm.getFunctionAt(r.getToAddress())
      if g:ans.append((i.getAddress().getOffset(),g.getEntryPoint().getOffset(),str(r.getReferenceType())))
   return ans
  graph={}
  def edges(ent):
   if ent not in graph: graph[ent]=out(fm.getFunctionAt(A(ent)))
   return graph[ent]
  def decomp(ea):
   f=f_at(ea); print("\n## DECOMP %s"%fd(f))
   if not f:return
   r=dec.decompileFunction(f,180,mon)
   print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "DECOMPILE_FAILED")

  print("# POSITIVE CONTROLS")
  for site,want,label in [(0xB7C0E,0x40002E3F,"IGN read"),(0xACDB0,0x40003CB1,"RS set A"),(0xACDBE,0x40003C1E,"RS set B"),(0x7248,0xFFF94034,"DSPI1 PUSHR")]:
   i=L.getInstructionAt(A(site)); refs=[r.getToAddress().getOffset() for r in i.getReferencesFrom()] if i else []
   print("%s %s @0x%06X %s refs=%s"%("PASS" if want in refs else "FAIL",label,site,fmt(i),["0x%08X"%x for x in refs]))

  print("\n# DSPI REGISTER CENSUS")
  dfuncs={}
  for base,name in DSPI.items():
   rows=[]
   for off,rn in REGS.items():
    for r in rm.getReferencesTo(A(base+off)):
     site=r.getFromAddress().getOffset(); i=L.getInstructionAt(r.getFromAddress()); f=fm.getFunctionContaining(r.getFromAddress())
     rows.append((site,rn,str(r.getReferenceType()),f,fmt(i)))
     if f:dfuncs[f.getEntryPoint().getOffset()]=f
   print("%s base=0x%08X refs=%d"%(name,base,len(rows)))
   for site,rn,rt,f,txt in sorted(rows):print("  0x%06X %-6s %-22s %-38s %s"%(site,rn,rt,fd(f),txt))
  print("DSPI owner functions=%d %s"%(len(dfuncs),["0x%06X"%x for x in sorted(dfuncs)]))

  print("\n# REFERENCES/CALLERS OF DSPI OWNER FUNCTIONS")
  for ent,f in sorted(dfuncs.items()):
   refs=[]
   for r in rm.getReferencesTo(f.getEntryPoint()):
    sf=fm.getFunctionContaining(r.getFromAddress()); refs.append((r.getFromAddress().getOffset(),str(r.getReferenceType()),fd(sf),fmt(L.getInstructionAt(r.getFromAddress()))))
   print("%s refs=%d"%(fd(f),len(refs)))
   for x in sorted(refs):print("  0x%06X %-22s %-40s %s"%x)

  readers={}
  for cell,nm in CELLS.items():
   fs={}
   for r in rm.getReferencesTo(A(cell)):
    if r.getReferenceType().isRead():
     f=fm.getFunctionContaining(r.getFromAddress())
     if f:fs[f.getEntryPoint().getOffset()]=f
   readers[cell]=fs; print("%s reader_functions=%d"%(nm,len(fs)))

  print("\n# TARGET READER -> DSPI OWNER RESOLVED PATHS depth<=%d"%MAX_DEPTH)
  paths=[]; dset=set(dfuncs)
  for cell,nm in CELLS.items():
   for start in sorted(readers[cell]):
    q=deque([(start,0,[start])]); seen={start}
    while q:
     cur,d,path=q.popleft()
     if d>=MAX_DEPTH:continue
     for site,nxt,rt in edges(cur):
      np=path+[nxt]
      if nxt in dset:paths.append((nm,start,site,nxt,np))
      elif nxt not in seen:
       seen.add(nxt); q.append((nxt,d+1,np))
  uniq={(x[0],x[1],x[2],x[3],tuple(x[4])):x for x in paths}
  for nm,start,site,nxt,path in sorted(uniq.values()):print("%s start=0x%06X call=0x%06X target=0x%06X depth=%d path=%s"%(nm,start,site,nxt,len(path)-1,"->".join("%06X"%x for x in path)))
  print("resolved_path_rows=%d"%len(uniq))
  # same-walk control: DSPI init/transfer relation should be reachable if any direct call exists
  print("CONTROL graph has DSPI ownership and PUSHR functions: %s"%("PASS" if 0x71EE in dset and 0x110F22 in dset else "FAIL"))

  print("\n# COMPUTED CALLS IN TARGET READERS (holes)")
  ncomp=0
  for cell,nm in CELLS.items():
   for ent,f in sorted(readers[cell].items()):
    it=L.getInstructions(f.getBody(),True)
    while it.hasNext():
     i=it.next(); m=i.getMnemonicString().lower()
     if "bctrl" in m or m in ("se_blrl","se_bctr","e_bctrl","e_bctr"):
      ncomp+=1; print("%s %s site=0x%06X %s"%(nm,fd(f),i.getAddress().getOffset(),fmt(i)))
  print("computed_calls_in_target_reader_functions=%d"%ncomp)

  print("\n# DECOMPILES")
  for ea in sorted(set(KNOWN)|set(dfuncs)):decomp(ea)
  dec.dispose()
 finally:p.close()

if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
