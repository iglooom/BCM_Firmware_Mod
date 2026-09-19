#!/usr/bin/env python3
"""Resolve SIUL pin config and eMIOS1 user call context, read-only."""
import os,sys,traceback
os.environ['GHIDRA_INSTALL_DIR']='/opt/ghidra'
import pyghidra;pyghidra.start()
from jpype import JArray,JByte
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT='/home/gl/Projects/ford/BCM/Research'
FUNS=[0x39374,0x3F3B6,0x3F3E0,0x40F2A,0x43206,0x60D6C]
def main():
 p=GhidraProject.openProject(ROOT+'/ghidra_proj_fullflash','BCM_OwnerFlash',True);pr=p.openProgram('/','cflash.bin',True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);mem=pr.getMemory();fm=pr.getFunctionManager();rm=pr.getReferenceManager();li=pr.getListing()
  def rb(a,n):
   b=JArray(JByte)(n);g=mem.getBytes(A(a),b);return bytes((x&255) for x in b) if g==n else None
  def fmt(i):return '%s %-10s %s'%(''.join('%02X'%(b&255) for b in i.getBytes()),i.getMnemonicString(),' '.join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())))
  print('# PIN CONFIG RAW')
  for a,n in [(0x16B28,0x340),(0x17374,0x100),(0x175D4,0x80)]:print('0x%06X %s'%(a,rb(a,n).hex().upper()))
  print('# SELECTED 4-BYTE PAD RECORDS (pad,pcr_hi,pcr_lo,gpdo_init)')
  for pad in [71,97,103,110,124]:
   a=0x17380+pad*4
   print('pad=%d rec=0x%06X raw=%s'%(pad,a,rb(a,4).hex().upper()))
  dec=DecompInterface();dec.openProgram(pr);mon=ConsoleTaskMonitor()
  for ea in FUNS:
   f=fm.getFunctionAt(A(ea));z=dec.decompileFunction(f,120,mon);print('\n## DECOMP 0x%06X %s'%(ea,f.getName()));print(z.getDecompiledFunction().getC() if z and z.decompileCompleted() else 'FAIL')
   print('# CALLERS')
   for r in rm.getReferencesTo(f.getEntryPoint()):
    if r.getReferenceType().isCall() or r.getReferenceType().isJump():
     cf=fm.getFunctionContaining(r.getFromAddress());print(' ',r.getFromAddress(),cf.getName() if cf else 'UNSWEPT',fmt(li.getInstructionAt(r.getFromAddress())))
  dec.dispose()
 finally:p.close()
if __name__=='__main__':
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
