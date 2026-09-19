#!/usr/bin/env python3
"""Bench VBF: poke service + pin-141 hold + SHUTDOWN-suppress + PwMdeExten-hold.

Arm bytes (poke8 via 381_poke.py):
  0x40011060 = 1  pin-141 hold HIGH (PCM power keep-alive)
  0x40011061 = 1  suppress 0x150 ImmoControlCmd SHUTDOWN(6)
  0x40011062 = 1  force 0x0C8 PwMdeExten = Running_Running_2 (7)   <-- NEW (this test)
Edits: peek+rs poke service ; pin124 ; shutsup (2 hooks/2 caves) ; pwmde (2 hooks/2 caves).
NOTE: shutsup + pwmde SHARE hooks 0xFC2C2/0xFC440. Order: each hook branches to its
own cave; caves chain (shutsup cave -> pwmde cave) instead of both replacing the hook.
We resolve this by chaining: hook -> shutsup cave -> (its tail branch) ... but both
tails must run. Simpler: ONE hook target per packer that does BOTH edits. So this
builder REPLACES shutsup's 2 caves with COMBINED caves doing suppress+pwmde, and the
hooks point at the combined caves. shutsup-only VBF remains separate.
Integrity: sum8 -> block CRC16 -> file CRC32. Every edit byte-guarded.
"""
import hashlib, json, os, re, shutil, struct, zlib

ROOT = "/home/gl/Projects/ford/BCM/Research"
SRC = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTD = os.path.join(ROOT, "work", "pwpck-bcm")
BK = os.path.join(ROOT, "work", "backups")
PEEK = json.load(open(os.path.join(ROOT, "work", "peek", "peek_blobs.json")))
RS = json.load(open(os.path.join(ROOT, "work", "rs-trigger", "rs_blobs.json")))
PIN = json.load(open(os.path.join(OUTD, "pin124_blobs.json")))
CMB = json.load(open(os.path.join(OUTD, "combined_supp_pwmde_blobs.json")))
APP_BASE = 0x10020
SUM8_AT = 0x13FFFE
SRC_SHA_PREFIX = "1569cde589ec546f"


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    i = d.find(b"header"); depth = 0; j = d.find(b"{", i)
    while j < len(d):
        if d[j] == 0x7B: depth += 1
        elif d[j] == 0x7D:
            depth -= 1
            if depth == 0: return j + 1
        j += 1


def parse(path):
    d = bytearray(open(path, "rb").read()); off = hdr_end(d)
    while d[off] in (0x0D, 0x0A, 0x20, 0x09): off += 1
    blocks = []; p = off
    while p + 8 <= len(d):
        s, ln = struct.unpack(">II", d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d): break
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p = p + 8 + ln + 2
    return d, off, blocks


def main():
    os.makedirs(BK, exist_ok=True)
    edits = [
        (PEEK["hook_addr"], bytes(PEEK["hook"]), bytes(PEEK["oem_hook_bytes"]), "peek hook"),
        (PEEK["cave_addr"], bytes(PEEK["cave"]), b"\xFF" * len(PEEK["cave"]), "peek cave"),
        (RS["peek_tail_addr"], bytes(RS["peek_tail_new"]), bytes(RS["peek_tail_old"]), "peek->rs chain"),
        (RS["cave_addr"], bytes(RS["cave"]), b"\xFF" * len(RS["cave"]), "rs/poke cave"),
        (PIN["hook_addr"], bytes(PIN["hook"]), bytes(PIN["oem_hook"]), "pin124 hook"),
        (PIN["cave_addr"], bytes(PIN["cave"]), b"\xFF" * len(PIN["cave"]), "pin124 cave"),
        (CMB["hook1"], bytes(CMB["h1"]), bytes(CMB["oem_h1"]), "combined hook1"),
        (CMB["hook2"], bytes(CMB["h2"]), bytes(CMB["oem_h2"]), "combined hook2"),
        (CMB["cave1"], bytes(CMB["c1"]), b"\xFF" * len(CMB["c1"]), "combined cave1"),
        (CMB["cave2"], bytes(CMB["c2"]), b"\xFF" * len(CMB["c2"]), "combined cave2"),
    ]
    caves = [(PEEK["cave_addr"], len(PEEK["cave"])), (RS["cave_addr"], len(RS["cave"])),
             (PIN["cave_addr"], len(PIN["cave"])), (CMB["cave1"], len(CMB["c1"])), (CMB["cave2"], len(CMB["c2"]))]
    for i in range(len(caves)):
        for j in range(i + 1, len(caves)):
            a0, l0 = caves[i]; a1, l1 = caves[j]
            assert a1 >= a0 + l0 or a0 >= a1 + l1, "cave overlap %r %r" % (caves[i], caves[j])

    h_src = hashlib.sha256(open(SRC, "rb").read()).hexdigest()
    assert h_src.startswith(SRC_SHA_PREFIX), "unexpected source VBF"
    bpath = os.path.join(BK, os.path.basename(SRC) + ".orig_%s" % h_src[:12])
    if not os.path.exists(bpath): shutil.copy2(SRC, bpath)

    d, ds, blocks = parse(SRC)
    appblk = [b for b in blocks if b["start"] == APP_BASE][0]
    rchw = [b for b in blocks if b["start"] == 0x10000][0]

    def fo(fa):
        assert APP_BASE <= fa < APP_BASE + appblk["length"], "0x%X outside app block" % fa
        return appblk["dataoff"] + (fa - APP_BASE)

    for addr, blob, expect, name in edits:
        o = fo(addr); got = bytes(d[o:o + len(expect)])
        assert got == expect, "GUARD %s @0x%06X: exp %s got %s" % (name, addr, expect[:8].hex(), got[:8].hex())
        d[o:o + len(blob)] = blob
        print("  %-16s @0x%06X  %dB  (guard OK)" % (name, addr, len(blob)))

    flat = bytearray(b"\xFF" * (0x140000 - 0x10000))
    flat[0:rchw["length"]] = d[rchw["dataoff"]:rchw["dataoff"] + rchw["length"]]
    flat[0x20:0x20 + appblk["length"]] = d[appblk["dataoff"]:appblk["dataoff"] + appblk["length"]]
    o = fo(SUM8_AT); old = struct.unpack_from(">H", d, o)[0]
    new = sum(flat[0:SUM8_AT - 0x10000]) & 0xFFFF
    struct.pack_into(">H", d, o, new); print("\n  sum8 0x%04X -> 0x%04X" % (old, new))
    for b in blocks:
        c = crc16(bytes(d[b["dataoff"]:b["dataoff"] + b["length"]]))
        d[b["crcoff"]:b["crcoff"] + 2] = struct.pack(">H", c)
        print("  crc16 block 0x%X -> 0x%04X" % (b["start"], c))
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    w = len(m.group(1)); d[m.start(1):m.end(1)] = ("%0*X" % (w, fc)).encode()
    print("  crc32 file -> 0x%08X" % fc)

    outp = os.path.join(OUTD, "JV6T-14C094-AD_pwmde-bench.VBF")
    open(outp, "wb").write(d)
    h = hashlib.sha256(bytes(d)).hexdigest()
    print("\nWROTE", outp, "\n  sha256", h)
    json.dump(dict(vbf=outp, sha256=h, sum8=new, crc32=fc,
                   pin_arm=PIN["pin_arm"], sup_arm=CMB["sup_arm"], pwmde_arm=CMB["pwmde_arm"]),
              open(os.path.join(OUTD, "build_info_pwmde.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
