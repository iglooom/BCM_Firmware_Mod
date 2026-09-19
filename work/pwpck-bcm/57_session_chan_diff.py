import sys, time, struct, socket
sys.path.insert(0, "work/bench")
from peeklib import Peeker, TESTER, ECU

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

# channel-state array: DAT_400075c4, stride 8/channel, ~48 channels
BASE = 0x400075c4
NCH = 48
def snap(p):
    out = {}
    for ch in range(NCH):
        a = BASE + ch * 8
        try: out[ch] = p.read32(a)
        except Exception: out[ch] = None
    return out

with Peeker() as p:
    p.wake()
    # verify peek alive
    try:
        v = p.read32(0x000DE278)
        print("peek liveness 0xDE278 = 0x%08X (%s)" % (v, "OK" if v == 0x70E8E000 else "??"))
    except Exception as e:
        print("peek DEAD:", e); sys.exit(1)

    print("\n-- snapshot A: DEFAULT session (relay OFF) --")
    uds(p, [0x10, 0x01]); time.sleep(0.3)
    A = snap(p)

    print("-- entering PROGRAMMING session (relay ON) --")
    r = uds(p, [0x10, 0x02]); print("   10 02 ->", r.hex() if r else "none")
    # keep it alive + let outputs settle
    for _ in range(3):
        with p._lock: p._send(TESTER, [0x02, 0x3E, 0x00])
        time.sleep(0.4)
    # does peek still work here?
    try:
        v = p.read32(0x000DE278)
        print("   peek in prog-session:", "OK 0x%08X" % v if v == 0x70E8E000 else "0x%08X ??" % v)
        B = snap(p)
        alive = True
    except Exception as e:
        print("   peek unavailable in programming session:", e); B = {}; alive = False

    # back to default
    uds(p, [0x10, 0x01])

    if alive:
        print("\n=== channels whose state changed (default -> programming) ===")
        any_ch = False
        for ch in range(NCH):
            if A.get(ch) is not None and B.get(ch) is not None and A[ch] != B[ch]:
                print("  ch 0x%02X (@0x%08X):  %08X -> %08X" % (ch, BASE + ch*8, A[ch], B[ch]))
                any_ch = True
        if not any_ch:
            print("  (no change in this array -- relay state lives elsewhere)")
