#!/usr/bin/env python3
"""Resolve the timer-manager init argument and decode its record array read-only."""
import os,sys,traceback
os.environ['GHIDRA_INSTALL_DIR']='/opt/ghidra'
import pyghidra;pyghidra.start()
from jpype import JArray, JByte
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT='/home/gl/Projects/ford/BCM/Research'
def main():
 p=GhidraProject.openProject(ROOT+'/ghidra_proj_fullflash','BCM_OwnerFlash',True);pr=p.openProgram('/','cflash.bin',True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);fm=pr.getFunctionManager();rm=pr.getReferenceManager();li=pr.getListing();mem=pr.getMemory()
  def fmt(i):return '%s %-10s %s'%(''.join('%02X'%(b&255) for b in i.getBytes()),i.getMnemonicString(),' '.join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())))
  def rb(a,n):
   b=JArray(JByte)(n);g=mem.getBytes(A(a),b);return bytes((x & 0xff) for x in b) if g==n else None
  target=fm.getFunctionAt(A(0x3B542)); callers=[]
  print('# CALLERS OF TIMER MANAGER INIT 0x3B542')
  for r in rm.getReferencesTo(target.getEntryPoint()):
   if not(r.getReferenceType().isCall() or r.getReferenceType().isJump()):continue
   site=r.getFromAddress();f=fm.getFunctionContaining(site);callers.append(f)
   print('call=%s fn=%s'%(site,f.getName() if f else 'UNSWEPT'))
   cur=li.getInstructionAt(site); win=[]
   for _ in range(24):
    cur=cur.getPrevious() if cur else None
    if not cur:break
    win.append(cur)
   for i in reversed(win):print('  %s %s'%(i.getAddress(),fmt(i)))
   print('  %s %s'%(site,fmt(li.getInstructionAt(site))))
  dec=DecompInterface();dec.openProgram(pr);mon=ConsoleTaskMonitor()
  for f in callers:
   if not f:continue
   z=dec.decompileFunction(f,120,mon);print('\n## DECOMP %s %s'%(f.getEntryPoint(),f.getName()));print(z.getDecompiledFunction().getC() if z and z.decompileCompleted() else 'FAIL')
  # Candidate pointer constants used to load r3 in caller windows and well-known 0x17050.
  print('\n# CANDIDATE CONFIG HEADERS')
  for a in [0x16E68,0x17050]:
   b=rb(a,0x40);print('0x%06X %s'%(a,b.hex().upper() if b else 'UNREADABLE'))
  dec.dispose()
 finally:p.close()
if __name__=='__main__':
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
