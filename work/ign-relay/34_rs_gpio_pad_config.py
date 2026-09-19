#!/usr/bin/env python3
"""Read-only Ghidra decode of PC2/PC3/PG11 pad-init records."""
import os,sys,traceback
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra;pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True);pr=p.openProgram("/","cflash.bin",True)
 try:
  af=pr.getAddressFactory().getDefaultAddressSpace();A=lambda x:af.getAddress(x);m=pr.getMemory();want={34:"PC2",35:"PC3",107:"PG11"};seen={}
  print("SCOPE app pad table 149 records at 0x17380, stride 4, byte0 pad byte1 control +2 PCR big-endian")
  for i in range(149):
   a=0x17380+i*4;raw=[m.getByte(A(a+j))&255 for j in range(4)]
   if raw[0] in want:
    pcr=(raw[2]<<8)|raw[3];seen[raw[0]]=True;print("pad=%d %s record=0x%06X raw=%s PCR=0x%04X PA=%d OBE=%d IBE=%d"%(raw[0],want[raw[0]],a,"".join("%02X"%x for x in raw),pcr,(pcr>>10)&3,(pcr>>9)&1,(pcr>>8)&1))
  print("CONTROL all_targets_found","PASS" if len(seen)==3 else "FAIL",sorted(seen))
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
