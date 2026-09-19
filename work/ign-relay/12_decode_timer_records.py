#!/usr/bin/env python3
"""Decode the static fallback runtime timer records and paired users, read-only."""
import os,sys,traceback,struct
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
import pyghidra
pyghidra.start()
from jpype import JArray, JByte
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
ROOT="/home/gl/Projects/ford/BCM/Research"
CONFIG=0x16E68
USER_FUNCS=[0x32C68,0x32D70,0x32DA0,0x32E56,0x3709A,0x371E0,0x40698,0x4072A,0x40BEA,0x40CA6,0x40F2A,0x43206,0x48518,0x4851E,0x485D8,0x48646,0x486E6,0x577D4,0x60D6C,0x60FC6,0x61000]

def main():
 p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj_fullflash"),"BCM_OwnerFlash",True)
 prog=p.openProgram("/","cflash.bin",True)
 try:
  af=prog.getAddressFactory().getDefaultAddressSpace();mem=prog.getMemory();fm=prog.getFunctionManager();listing=prog.getListing();rm=prog.getReferenceManager()
  A=lambda x:af.getAddress(x)
  def rb(a,n):
   b=JArray(JByte)(n); got=mem.getBytes(A(a),b)
   if got!=n:raise RuntimeError("short read 0x%x"%a)
   return bytes((x & 0xff) for x in b)
  def u32(a):return int.from_bytes(rb(a,4),"big")
  def fmt(i):
   return "%s %-10s %s"%("".join("%02X"%(b&255) for b in i.getBytes()),i.getMnemonicString()," ".join(str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())))
  print("# POSITIVE CONTROL / STATIC CONFIG HEADER")
  hdr=rb(CONFIG,16); n=hdr[0]; recptr=u32(CONFIG+4)
  print("fallback=0x%06X bytes=%s count=%d record_ptr=0x%08X"%(CONFIG,hdr.hex().upper(),n,recptr))
  ok=(n==17 and recptr==0x16e70)
  print("CONTROL expected count=17 and record_ptr=0x16E70: %s"%("PASS" if ok else "FAIL"))
  print("references to record_ptr target=%d"%sum(1 for _ in rm.getReferencesTo(A(recptr))))
  print("\n# 0x1C RUNTIME RECORDS (static fallback copied/used in RAM)")
  em1=[]
  for ch in range(n):
   a=recptr+ch*0x1c;b=rb(a,0x1c); hw=b[0]; flags=int.from_bytes(b[4:8],"big"); v8=int.from_bytes(b[8:12],"big"); vc=int.from_bytes(b[12:16],"big"); en=b[0x10]
   if hw<0x20: kind="eMIOS0:%d"%hw
   elif hw<0x40:kind="eMIOS1:%d"%(hw-0x20);em1.append(ch)
   elif hw<0x48:kind="PIT:%d"%(hw-0x40)
   elif hw<0x4c:kind="STM:%d"%(hw-0x48)
   else:kind="OTHER:%d"%hw
   print("logical=%02d rec=0x%06X raw=%s hw=0x%02X %-10s flags=0x%08X +7=0x%02X +8=0x%08X +C=0x%08X +10=%d"%(ch,a,b.hex().upper(),hw,kind,flags,b[7],v8,vc,en))
  print("eMIOS1 logical channels=%s"%em1)
  print("\n# eMIOS1 EXACT UC REGISTERS")
  for ch in em1:
   hw=rb(recptr+ch*0x1c,1)[0]; phys=hw-0x20;base=0xC3FA4020+phys*0x20
   print("logical=%d hwunit=0x%02X physical_ch=%d CADR=0x%08X CBDR=0x%08X CCR=0x%08X CSR=0x%08X"%(ch,hw,phys,base,base+4,base+0xc,base+0x10))
  print("\n# THUNK / INITIALIZER INSTRUCTIONS")
  for lo,hi in [(0x10DF36,0x10DF76),(0x3B542,0x3B5A0),(0x3BA1C,0x3BA40)]:
   print("range 0x%06X..0x%06X"%(lo,hi));it=listing.getInstructions(A(lo),True)
   while it.hasNext():
    i=it.next();ea=i.getAddress().getOffset()
    if ea>=hi:break
    print("  0x%06X %s"%(ea,fmt(i)))
  dec=DecompInterface();dec.openProgram(prog);mon=ConsoleTaskMonitor()
  print("\n# USERS OF TIMER LOGICAL CHANNELS (for paired/pulse architecture)")
  for ea in USER_FUNCS:
   f=fm.getFunctionAt(A(ea))
   if not f:continue
   r=dec.decompileFunction(f,90,mon)
   print("\n## 0x%06X %s"%(ea,f.getName()))
   print(r.getDecompiledFunction().getC() if r and r.decompileCompleted() else "DECOMPILE_FAILED")
  dec.dispose()
 finally:p.close()
if __name__=="__main__":
 try:main()
 except Exception:traceback.print_exc();sys.stdout.flush();sys.stderr.flush();os._exit(1)
 sys.stdout.flush();sys.stderr.flush();os._exit(0)
