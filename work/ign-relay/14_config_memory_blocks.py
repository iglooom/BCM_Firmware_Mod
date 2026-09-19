#!/usr/bin/env python3
"""Inspect overlapping memory blocks and bytes around timer config, read-only."""
import os,sys,traceback
os.environ['GHIDRA_INSTALL_DIR']='/opt/ghidra'
import pyghidra;pyghidra.start()
from jpype import JArray, JByte
from ghidra.base.project import GhidraProject
ROOT='/home/gl/Projects/ford/BCM/Research'
def main():
 p=GhidraProject.openProject(ROOT+'/ghidra_proj_fullflash','BCM_OwnerFlash',True);pr=p.openProgram('/','cflash.bin',True)
 try:
  af=pr.getAddressFactory();mem=pr.getMemory()
  print('# ADDRESS SPACES')
  for s in af.getAddressSpaces():print(s.getName(),s.getType(),s.getMinAddress(),s.getMaxAddress())
  print('# MEMORY BLOCKS CONTAINING/NEAR CONFIG')
  for b in mem.getBlocks():
   lo=b.getStart().getOffset();hi=b.getEnd().getOffset()
   if lo<=0x173ff and hi>=0x16000:print(b.getName(),b.getStart(),b.getEnd(),'initialized',b.isInitialized(),'overlay',b.isOverlay())
  for a in [0x16a58,0x16e68,0x17050,0x17374]:
   print('ADDR',hex(a))
   for s in af.getAddressSpaces():
    try:
     ad=s.getAddress(a);b=mem.getBlock(ad)
     if b:
      buf=JArray(JByte)(64);n=mem.getBytes(ad,buf);print(' ',s.getName(),b.getName(),n,bytes((x & 0xff) for x in buf[:max(0,n)]).hex().upper())
    except Exception as e:pass
 finally:p.close()
if __name__=='__main__':
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
