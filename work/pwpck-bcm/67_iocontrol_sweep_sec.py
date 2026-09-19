import sys, time, struct, socket, json
sys.path.insert(0, "work/bench")
sys.path.insert(0, "/home/gl/Projects/ford/VBFlasher")
from peeklib import Peeker, TESTER, ECU
from ford_seckey import key_from_seed

BCM_SECRET = 0x64000B0C59
BCM_SECRET_L3 = 0xCD0D52F64D
NRC = {0x11:"svcNotSup",0x12:"subNotSup",0x13:"len",0x22:"condNotCorrect",0x31:"reqOutOfRange",
       0x33:"secDenied",0x35:"invalidKey",0x36:"exceedAttempts",0x37:"timeDelay",
       0x7e:"subNotSupInSess",0x7f:"svcNotSupInSess",0x78:"pending"}

def uds(p, body, wait=1.5):
    with p._lock:
        p._send(TESTER, [len(body)] + list(body))
        t0 = time.time()
        while time.time() - t0 < wait:
            try: f = p.sock.recv(16)
            except socket.timeout: continue
            cid, dlc, data = struct.unpack("=IB3x8s", f)
            if (cid & 0x7FF) != (ECU & 0x7FF): continue
            d = data[:dlc]
            if d and (d[0] >> 4) == 0:
                n = d[0] & 0xF; r = d[1:1+n]
                if r and r[0] == 0x7F and len(r) > 2 and r[2] == 0x78:
                    t0 = time.time(); continue
                return bytes(r)
    return None

def rs(r):
    if r is None: return "no-resp"
    if r[0] == 0x7F: return "NRC %02X %s" % (r[2] if len(r)>2 else 0, NRC.get(r[2] if len(r)>2 else 0,"?"))
    return "OK " + " ".join("%02X" % b for b in r)

def security(p, level_req=1):
    r = uds(p, [0x27, level_req])
    if not r or r[0] != 0x67:
        print("  seed req 27 %02X -> %s" % (level_req, rs(r))); return False
    seed = list(r[2:5])
    if seed == [0, 0, 0]:
        print("  already unlocked (seed 000000)"); return True
    secret = BCM_SECRET_L3 if level_req == 3 else BCM_SECRET
    key = key_from_seed(seed, secret)
    r2 = uds(p, [0x27, level_req + 1] + list(key))
    ok = r2 and r2[0] == 0x67
    print("  27 %02X seed %s -> key %s (secret %010X) -> %s" %
          (level_req, bytes(seed).hex(), key.hex(), secret, rs(r2)))
    return ok

MAP = json.load(open("work/pwpck-bcm/iocontrol_did_map.json"))
DIDS = [row[0] for row in MAP]

import argparse
ap = argparse.ArgumentParser()
ap.add_argument("--hold", type=float, default=3.0)
ap.add_argument("--state", default="01")
ap.add_argument("--start", type=int, default=0)
ap.add_argument("--level", type=int, default=1, help="security level request (1 or 3)")
a = ap.parse_args()
stateb = int(a.state, 16)

with Peeker() as p:
    p.wake()
    print("session 10 03 ->", rs(uds(p, [0x10, 0x03]))); time.sleep(0.2)
    print("security access level %d:" % a.level)
    unlocked = security(p, a.level)
    print("  -> %s" % ("UNLOCKED" if unlocked else "NOT unlocked (continuing anyway)"))
    print("=" * 64)
    print("2F sweep (security %s), state=0x%02X, %.1fs hold on accepted. WATCH RELAY." %
          ("on" if unlocked else "off", stateb, a.hold))
    print("=" * 64)
    try:
        for i, did in enumerate(DIDS):
            if i < a.start: continue
            hi, lo = (did >> 8) & 0xFF, did & 0xFF
            # try shortTermAdjust with 1, then 2, then 3 state bytes (auto-discover length)
            r = None; used = 0
            for nbytes in (1, 2, 3):
                body = [0x2F, hi, lo, 0x03] + [stateb] * nbytes
                r = uds(p, body)
                used = nbytes
                # NRC 13 = wrong length -> try a longer payload; anything else -> stop
                if not (r and r[0] == 0x7F and len(r) > 2 and r[2] == 0x13):
                    break
            acc = r and r[0] == 0x6F
            print("  [%2d] DID 0x%04X (%dB): %s%s" % (i, did, used, rs(r), "  <-- watch" if acc else ""), flush=True)
            if acc:
                time.sleep(a.hold)
                uds(p, [0x2F, hi, lo, 0x00]); time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[interrupted]")
    finally:
        uds(p, [0x10, 0x01]); print("\nback to default.")
