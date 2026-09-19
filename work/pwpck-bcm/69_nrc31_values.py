import sys, time, struct, socket, json
sys.path.insert(0, "work/bench")
sys.path.insert(0, "/home/gl/Projects/ford/VBFlasher")
from peeklib import Peeker, TESTER, ECU
from ford_seckey import key_from_seed
SEC3 = 0xCD0D52F64D
NRC = {0x11:"svcNotSup",0x13:"len",0x22:"condNotCorrect",0x31:"reqOutOfRange",0x33:"secDenied",
       0x35:"invalidKey",0x7e:"subNotSupInSess",0x78:"pending"}
def uds(p, body, wait=1.2):
    with p._lock:
        p._send(TESTER, [len(body)] + list(body)); t0 = time.time()
        while time.time() - t0 < wait:
            try: f = p.sock.recv(16)
            except socket.timeout: continue
            cid, dlc, data = struct.unpack("=IB3x8s", f)
            if (cid & 0x7FF) != (ECU & 0x7FF): continue
            d = data[:dlc]
            if d and (d[0] >> 4) == 0:
                n = d[0] & 0xF; r = d[1:1+n]
                if r and r[0]==0x7F and len(r)>2 and r[2]==0x78: t0=time.time(); continue
                return bytes(r)
    return None
def rs(r):
    if r is None: return "no-resp"
    if r[0]==0x7F: return "NRC %02X %s"%(r[2] if len(r)>2 else 0, NRC.get(r[2] if len(r)>2 else 0,"?"))
    return "OK "+" ".join("%02X"%b for b in r)
def sec3(p):
    r=uds(p,[0x27,3])
    if not r or r[0]!=0x67: return False
    seed=list(r[2:5])
    if seed==[0,0,0]: return True
    r2=uds(p,[0x27,4]+list(key_from_seed(seed,SEC3)))
    return r2 and r2[0]==0x67

# NRC31 DIDs: retry with a range of control values (shortTermAdjust, 1 byte).
NRC31 = [0x4068,0x406B,0x4070,0x4073,0x4074,0x4075,0x4076,0x4077,0x4078,0x4079,0x407B,0x407D,
         0x407E,0x407F,0x4080,0x4081,0x411D,0xEE0E,0xEE3A,0xEE41,0xEE4E,0xEEBF,0xEEC2,0x421D,
         0x4236,0x4237,0x61BC,0x61BD,0x7157,0x7158,0x41A1]
VALUES = [0x02, 0x0F, 0x50, 0x98, 0xFF]
import argparse
ap=argparse.ArgumentParser(); ap.add_argument("--hold",type=float,default=2.0); a=ap.parse_args()
with Peeker() as p:
    p.wake(); uds(p,[0x10,0x03]); ok=sec3(p)
    print("level3:", "UNLOCKED" if ok else "FAILED"); print("="*60)
    print("Retrying NRC31 DIDs with values %s, %.1fs hold on accept. WATCH RELAY."%([hex(v) for v in VALUES],a.hold))
    print("="*60)
    try:
        for did in NRC31:
            hi,lo=(did>>8)&0xFF,did&0xFF
            for v in VALUES:
                r=uds(p,[0x2F,hi,lo,0x03,v])
                if r and r[0]==0x6F:
                    print("  DID 0x%04X val 0x%02X : %s  <-- watch"%(did,v,rs(r)),flush=True)
                    time.sleep(a.hold); uds(p,[0x2F,hi,lo,0x00]); time.sleep(0.15)
                    break
            else:
                print("  DID 0x%04X : all values rejected (%s)"%(did,rs(r)))
    except KeyboardInterrupt: print("\n[interrupted]")
    finally: uds(p,[0x10,0x01]); print("\nback to default.")
