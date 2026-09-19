import sys, time, struct, socket, json
sys.path.insert(0, "work/bench")
from peeklib import Peeker, TESTER, ECU

NRC = {0x11:"svcNotSup",0x12:"subNotSup",0x13:"len",0x22:"condNotCorrect",0x31:"reqOutOfRange",
       0x33:"secDenied",0x7e:"subNotSupInSess",0x7f:"svcNotSupInSess",0x78:"pending"}

def uds(p, body, wait=1.2):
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

# IOControl DIDs (output actuators) discovered statically
MAP = json.load(open("work/pwpck-bcm/iocontrol_did_map.json"))
DIDS = [row[0] for row in MAP]

def resp_str(r):
    if r is None: return "no-resp"
    if r[0] == 0x7F: return "NRC %02X %s" % (r[2] if len(r)>2 else 0, NRC.get(r[2] if len(r)>2 else 0,"?"))
    return "OK " + " ".join("%02X" % b for b in r)

import argparse
ap = argparse.ArgumentParser()
ap.add_argument("--hold", type=float, default=2.0)
ap.add_argument("--state", default="01", help="control state byte hex (01=on/high)")
ap.add_argument("--start", type=int, default=0)
ap.add_argument("--session", default="03", help="session before sweep: 03 extended / 02 programming / none")
a = ap.parse_args()
stateb = int(a.state, 16)

with Peeker() as p:
    p.wake()
    if a.session != "none":
        r = uds(p, [0x10, int(a.session, 16)])
        print("session 10 %s -> %s" % (a.session, resp_str(r)))
        time.sleep(0.3)
    print("=" * 64)
    print("IOControl 2F sweep: %d DIDs, shortTermAdjust(03) state=0x%02X, %.1fs each" %
          (len(DIDS), stateb, a.hold))
    print("Tell me the DID when the ignition relay lights.")
    print("=" * 64)
    try:
        for i, did in enumerate(DIDS):
            if i < a.start: continue
            hi, lo = (did >> 8) & 0xFF, did & 0xFF
            # 2F <DIDhi> <DIDlo> 03 <state>  (03 = shortTermAdjust)
            r = uds(p, [0x2F, hi, lo, 0x03, stateb])
            tag = "  <-- watch" if (r and r[0] == 0x6F) else ""
            print("  [%2d] DID 0x%04X : %s%s" % (i, did, resp_str(r), tag), flush=True)
            if r and r[0] == 0x6F:
                time.sleep(a.hold)
                # return control to ECU: 2F <did> 00
                uds(p, [0x2F, hi, lo, 0x00])
                time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n[interrupted]")
    finally:
        uds(p, [0x10, 0x01])
        print("\nback to default session.")
