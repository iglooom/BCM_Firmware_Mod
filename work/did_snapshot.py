#!/usr/bin/env python3
"""Read-only BCM DID snapshot / diff.

  did_snapshot.py snap OUT.json [--reps N] [--unlock [--level1]]   read every DID in work/owner/did_table.json
  did_snapshot.py diff A.json B.json         print DIDs whose bytes differ (A -> B)

Services sent: 10 01, 10 03, 22 <DID>, 3E 80 (TesterPresent), then back to 10 01.
--unlock adds 27 03/04 (SecurityAccess, no data change). No 2E/2F/31. Each DID is read --reps times; DIDs whose value changes within one
snapshot are flagged 'volatile' (counters, voltages) so the diff can separate them.
"""
import json, os, socket, struct, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
SOL_CAN_ISOTP, CAN_ISOTP_OPTS = 106, 1
TX_PAD, RX_PAD = 0x004, 0x008


def open_isotp(iface="can0", tx=0x726, rx=0x72E):
    s = socket.socket(socket.AF_CAN, socket.SOCK_DGRAM, socket.CAN_ISOTP)
    s.setsockopt(SOL_CAN_ISOTP, CAN_ISOTP_OPTS,
                 struct.pack("=IIBBBB", TX_PAD | RX_PAD, 0, 0, 0, 0, 0))
    s.bind((iface, rx, tx))
    return s


def req(s, data, timeout=1.0):
    """Send request, return final response (skips 7F xx 78, resetting the clock)."""
    s.settimeout(timeout)
    s.send(data)
    deadline = time.time() + timeout
    while True:
        try:
            s.settimeout(max(0.01, deadline - time.time()))
            r = s.recv(4096)
        except socket.timeout:
            return None
        if len(r) >= 3 and r[0] == 0x7F and r[2] == 0x78:
            deadline = time.time() + 5.0
            continue
        if r[0] == data[0] + 0x40 or (r[0] == 0x7F and r[1] == data[0]):
            return r


def read_all(s, dids):
    out = {}
    last_tp = time.time()
    for d in dids:
        if time.time() - last_tp > 2.0:
            s.send(b"\x3E\x80"); last_tp = time.time(); time.sleep(0.005)
        r = req(s, bytes([0x22, d >> 8, d & 0xFF]))
        if r is None:
            out[d] = "timeout"
        elif r[0] == 0x62 and r[1:3] == bytes([d >> 8, d & 0xFF]):
            out[d] = r[3:].hex()
        elif r[0] == 0x7F:
            out[d] = "NRC%02X" % r[2]
        else:
            out[d] = "bad:" + r.hex()
    return out


def snap(path, reps, unlock=False):
    tab = json.load(open(os.path.join(ROOT, "owner/did_table.json")))
    dids = sorted(int(x["did"], 16) if isinstance(x, dict) else int(x, 16) if isinstance(x, str) else x
                  for x in tab["dids"])
    s = open_isotp()
    for sess in (b"\x10\x01", b"\x10\x03"):
        r = req(s, sess)
        print("session", sess.hex(), "->", r.hex() if r else None)
        if not r or r[0] != 0x50:
            sys.exit("session change failed; BCM awake?")
    if unlock:
        # 27 03/04, secret proven on the UCDS capture BCM_read_DIDs (seed 2B46CF -> key F09FCA)
        sys.path.insert(0, "/home/gl/Projects/ford/VBFlasher")
        from ford_seckey import key_from_seed
        time.sleep(1.0)  # 27 04 straight after 10 03 -> NRC 37 (delay not expired)
        lvl = 1 if "--level1" in sys.argv else 3
        sec = {1: "16C0BF803D", 3: "CD0D52F64D"}[lvl]
        r = req(s, bytes([0x27, lvl]))
        if not r or r[0] != 0x67:
            sys.exit("27 %02X refused: %s" % (lvl, r.hex() if r else None))
        seed = r[2:5]
        key = key_from_seed(seed, bytes.fromhex(sec)) if any(seed) else b"\0\0\0"
        r = req(s, bytes([0x27, lvl + 1]) + key)
        print("27 %02X seed" % lvl, seed.hex(), "-> key", key.hex(), "->", r.hex() if r else None)
        if not r or r[0] != 0x67:
            sys.exit("unlock failed")
    runs = []
    for k in range(reps):
        t = time.time(); runs.append(read_all(s, dids))
        print("pass %d: %d DIDs in %.1fs" % (k + 1, len(dids), time.time() - t))
    req(s, b"\x10\x01")
    res = {}
    for d in dids:
        vals = [r[d] for r in runs]
        res["%04X" % d] = {"v": vals[-1], "volatile": len(set(vals)) > 1, "all": sorted(set(vals))}
    ok = sum(1 for v in res.values() if not v["v"].startswith(("NRC", "timeout", "bad")))
    nrc = {}
    for v in res.values():
        if v["v"].startswith(("NRC", "timeout")):
            nrc[v["v"]] = nrc.get(v["v"], 0) + 1
    json.dump({"time": time.time(), "reps": reps, "dids": res}, open(path, "w"), indent=1)
    print("%s: %d positive, %d volatile, refused %s" %
          (path, ok, sum(v["volatile"] for v in res.values()), nrc))


def diff(a, b):
    A, B = json.load(open(a))["dids"], json.load(open(b))["dids"]
    for k in sorted(A):
        va, vb = A[k], B.get(k)
        if vb is None or va["v"] == vb["v"]:
            continue
        vol = va["volatile"] or vb["volatile"]
        tag = "VOLATILE" if vol else "STABLE  "
        x = ""
        try:
            ba, bb = bytes.fromhex(va["v"]), bytes.fromhex(vb["v"])
            if len(ba) == len(bb):
                x = " changed bytes: " + ", ".join("d%d %02X->%02X (xor %02X)" % (i, p, q, p ^ q)
                                                  for i, (p, q) in enumerate(zip(ba, bb)) if p != q)
        except ValueError:
            pass
        print("%s DID %s  %s -> %s%s" % (tag, k, va["v"], vb["v"], x))


if __name__ == "__main__":
    if sys.argv[1] == "snap":
        reps = int(sys.argv[sys.argv.index("--reps") + 1]) if "--reps" in sys.argv else 3
        snap(sys.argv[2], reps, "--unlock" in sys.argv)
    elif sys.argv[1] == "diff":
        diff(sys.argv[2], sys.argv[3])
