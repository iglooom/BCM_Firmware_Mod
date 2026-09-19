import re, os, pyghidra, jpype
P="/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log"
LINE=re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows=[]
for ln in open(P):
    m=LINE.match(ln)
    if m: rows.append((float(m.group(1)),m.group(2).upper(),bytes.fromhex(m.group(3))))
t0=rows[0][0]
print("=== 0x0C8 frames t+31.5..32.3 (byte2 & byte5 are the movers) ===")
for t,c,d in rows:
    rel=t-t0
    if c=="0C8" and 31.5<rel<32.3 and len(d)==8:
        b2=d[2]; b5=d[5]
        f_b2_1_3=(b2>>1)&0x7
        print("  t+%.3f %s | byte2=%02X (f=(b2>>1)&7 -> %d)  byte5=%02X"%(rel,d.hex(),b2,f_b2_1_3,b5))

# candidate: value 7 running, 1 post via (byte2>>1)&7. Count how often each field value appears in run vs post
run=[d[2] for t,c,d in rows if c=="0C8" and 2<(t-t0)<31.3 and len(d)==8]
post=[d[2] for t,c,d in rows if c=="0C8" and (t-t0)>32.4 and len(d)==8]
from collections import Counter
print("\nrunning byte2 (>>1)&7 dist:", Counter((b>>1)&7 for b in run))
print("post    byte2 (>>1)&7 dist:", Counter((b>>1)&7 for b in post))
print("running byte2 (>>1)&0x1F dist:", Counter((b>>1)&0x1F for b in run))
print("post    byte2 (>>1)&0x1F dist:", Counter((b>>1)&0x1F for b in post))

# mailbox index for 0x0C8 (TX). Use gw_mbfull-style: read CAN0 filter/mailbox init.
os.environ["GHIDRA_INSTALL_DIR"]="/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject
ROOT="/home/gl/Projects/ford/BCM/Research"
project=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj"),"BCM_C1MCA",False)
program=project.openProgram("/","flash_merged.bin",False)
mem=program.getMemory()
af=program.getAddressFactory().getDefaultAddressSpace()
def A(x): return af.getAddress(x)
def rd32(a):
    b=jpype.JArray(jpype.JByte)(4); mem.getBytes(A(a),b); return int.from_bytes(bytes(x&0xFF for x in b),"big")
# The mailbox ID table used by the packer: search for 0x0C8<<? Ford stores ID as (id<<21) or (id<<18)?
# Standard FlexCAN ID register: SID in bits 28..18 => id<<18. 0x0C8<<18 = 0x3200000.
target_std = 0x0C8<<18
print("\n0x0C8 as FlexCAN standard ID reg value = 0x%08X (id<<18)"%target_std)
# scan flash app block for that constant (rough), report offsets
data=bytes(x&0xFF for x in jpype.JArray(jpype.JByte)(mem.getBytes(A(0x10020),1)*0)) if False else None
project.close()
import sys;sys.stdout.flush();sys.stderr.flush();os._exit(0)
