#!/usr/bin/env python3
"""Bench VBF: poke service + pin-141 hold + SHUTDOWN-suppress.

Lets 381_poke.py run the PWPCK_STATE_CHAIN §11 controls on a running RS engine:
  poke8 0x40011061 = 1  -> suppress ImmoControlCmd_T1=SHUTDOWN(6) on 0x150 (engine can't be CAN-stopped)
  poke8 0x40011061 = 0  -> passthrough (normal stop works)   [negative control]
  poke8 0x40011060 = 1  -> hold pin 141 high (PCM power keep-alive)
Edits: peek+rs poke service ; pin124 hook+cave ; shutsup 2 hooks + 2 caves.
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
SS = json.load(open(os.path.join(OUTD, "shutsup_blobs.json")))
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
    ds = off; blocks = []; p = off
    while p + 8 <= len(d):
        s, ln = struct.unpack(">II", d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d): break
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p = p + 8 + ln + 2
    return d, ds, blocks


def main():
    os.makedirs(BK, exist_ok=True)
    edits = [
        (PEEK["hook_addr"], bytes(PEEK["hook"]), bytes(PEEK["oem_hook_bytes"]), "peek hook"),
        (PEEK["cave_addr"], bytes(PEEK["cave"]), b"\xFF" * len(PEEK["cave"]), "peek cave"),
        (RS["peek_tail_addr"], bytes(RS["peek_tail_new"]), bytes(RS["peek_tail_old"]), "peek->rs chain"),
        (RS["cave_addr"], bytes(RS["cave"]), b"\xFF" * len(RS["cave"]), "rs/poke cave"),
        (PIN["hook_addr"], bytes(PIN["hook"]), bytes(PIN["oem_hook"]), "pin124 hook"),
        (PIN["cave_addr"], bytes(PIN["cave"]), b"\xFF" * len(PIN["cave"]), "pin124 cave"),
        (SS["hook1"], bytes(SS["h1"]), bytes(SS["oem_h1"]), "shutsup hook1"),
        (SS["hook2"], bytes(SS["h2"]), bytes(SS["oem_h2"]), "shutsup hook2"),
        (SS["cave1"], bytes(SS["c1"]), b"\xFF" * len(SS["c1"]), "shutsup cave1"),
        (SS["cave2"], bytes(SS["c2"]), b"\xFF" * len(SS["c2"]), "shutsup cave2"),
    ]
    caves = [(PEEK["cave_addr"], len(PEEK["cave"])), (RS["cave_addr"], len(RS["cave"])),
             (PIN["cave_addr"], len(PIN["cave"])), (SS["cave1"], len(SS["c1"])), (SS["cave2"], len(SS["c2"]))]
    for i in range(len(caves)):
        for j in range(i + 1, len(caves)):
            a0, l0 = caves[i]; a1, l1 = caves[j]
            assert a1 >= a0 + l0 or a0 >= a1 + l1, "cave overlap"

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

    outp = os.path.join(OUTD, "JV6T-14C094-AD_shutsup-bench.VBF")
    open(outp, "wb").write(d)
    h = hashlib.sha256(bytes(d)).hexdigest()
    print("\nWROTE", outp, "\n  sha256", h)
    json.dump(dict(vbf=outp, sha256=h, pin_arm=PIN["pin_arm"], sup_arm=SS["sup_arm"],
                   sum8=new, crc32=fc), open(os.path.join(OUTD, "build_info_shutsup.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
