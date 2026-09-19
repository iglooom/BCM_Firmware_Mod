#!/usr/bin/env python3
"""Build the COMBINED pwpck-bcm + peek + poke(rs-trigger DID) app VBF.

Purpose: let 381_poke.py drive the pwpck arm byte 0x40011000 on the flashed unit,
so the 0x150 ImmoControlCmd_T1 emitter can be bench-tested by poke.

Edits (all Ghidra-assembled + round-tripped by their own builders):
  pwpck:  hook 0xFC2C2 -> cave 0x117100 ; hook 0xFC440 -> cave 0x117300
  peek:   hook 0x10B764 -> cave 0x118000
  chain:  0x1181B2 (peek tail) -> cave 0x119000   (peek -> rs)
  rs/poke:cave 0x119000  (carries LOADVAL/POKE8/16/32 DID service)

NOTE: the rs cave ALSO carries the remote-start trigger depths (DE13..DE4A),
ARMSEQ/CALLFN/RSCANCEL. We include the whole proven cave (it is one blob) but
DO NOT include the seq periodic-hook cave (403) — this build only needs poke.
That means DE13/DE16/DE2C/DE38/DE4A depths are present; ARMSEQ (DE5C) is present
but the periodic seq cave it arms is NOT flashed, so ARMSEQ is inert here.

⚠ Because the rs cave is included, the remote-start trigger DIDs are live on this
image. For a poke-only bench test use ONLY 22 DE4C / DE52 (LOADVAL/POKE8). Do not
send DE13..DE4A / DE60 unless you intend the remote-start behaviour they carry.

Integrity: internal sum8 @0x13FFFE -> per-block CRC-16 -> file CRC-32.
Every edit is guarded by its expected pre-edit bytes.
"""
import hashlib, json, os, re, shutil, struct, zlib

ROOT = "/home/gl/Projects/ford/BCM/Research"
SRC = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTD = os.path.join(ROOT, "work", "pwpck-bcm")
BK = os.path.join(ROOT, "work", "backups")
PEEK_BLOBS = os.path.join(ROOT, "work", "peek", "peek_blobs.json")
RS_BLOBS = os.path.join(ROOT, "work", "rs-trigger", "rs_blobs.json")
PW_BLOBS = os.path.join(OUTD, "patch_blobs.json")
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
    os.makedirs(OUTD, exist_ok=True); os.makedirs(BK, exist_ok=True)
    pk = json.load(open(PEEK_BLOBS)); rs = json.load(open(RS_BLOBS)); pw = json.load(open(PW_BLOBS))

    # pwpck
    pw_edits = [
        (pw["hook1"], bytes(pw["h1"]), bytes(pw["oem_h1"]), "pwpck hook1"),
        (pw["hook2"], bytes(pw["h2"]), bytes(pw["oem_h2"]), "pwpck hook2"),
        (pw["cave1"], bytes(pw["c1"]), b"\xFF" * len(pw["c1"]), "pwpck cave1"),
        (pw["cave2"], bytes(pw["c2"]), b"\xFF" * len(pw["c2"]), "pwpck cave2"),
    ]
    # peek + chain + rs
    peek_edits = [
        (pk["hook_addr"], bytes(pk["hook"]), bytes(pk["oem_hook_bytes"]), "peek hook"),
        (pk["cave_addr"], bytes(pk["cave"]), b"\xFF" * len(pk["cave"]), "peek cave"),
        (rs["peek_tail_addr"], bytes(rs["peek_tail_new"]), bytes(rs["peek_tail_old"]), "peek->rs chain"),
        (rs["cave_addr"], bytes(rs["cave"]), b"\xFF" * len(rs["cave"]), "rs/poke cave"),
    ]
    edits = pw_edits + peek_edits

    # non-overlap across caves (hooks/chain excluded — chain sits inside peek cave)
    caves = [(pw["cave1"], len(pw["c1"]), "pwpck1"), (pw["cave2"], len(pw["c2"]), "pwpck2"),
             (pk["cave_addr"], len(pk["cave"]), "peek"), (rs["cave_addr"], len(rs["cave"]), "rs")]
    for i in range(len(caves)):
        for j in range(i + 1, len(caves)):
            a0, l0, n0 = caves[i]; a1, l1, n1 = caves[j]
            assert a1 >= a0 + l0 or a0 >= a1 + l1, "cave overlap %s/%s" % (n0, n1)

    h_src = hashlib.sha256(open(SRC, "rb").read()).hexdigest()
    print("source VBF sha256", h_src)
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
        assert got == expect, "GUARD FAILED %s @0x%06X: exp %s got %s" % (
            name, addr, expect[:8].hex(), got[:8].hex())
        d[o:o + len(blob)] = blob
        print("  %-16s @0x%06X  %dB  (guard OK)" % (name, addr, len(blob)))

    # layer 1: sum8
    flat = bytearray(b"\xFF" * (0x140000 - 0x10000))
    flat[0:rchw["length"]] = d[rchw["dataoff"]:rchw["dataoff"] + rchw["length"]]
    flat[0x20:0x20 + appblk["length"]] = d[appblk["dataoff"]:appblk["dataoff"] + appblk["length"]]
    o = fo(SUM8_AT); old = struct.unpack_from(">H", d, o)[0]
    new = sum(flat[0:SUM8_AT - 0x10000]) & 0xFFFF
    struct.pack_into(">H", d, o, new)
    print("\n  sum8 0x%04X -> 0x%04X" % (old, new))
    # layer 2: block CRC-16
    for b in blocks:
        c = crc16(bytes(d[b["dataoff"]:b["dataoff"] + b["length"]]))
        d[b["crcoff"]:b["crcoff"] + 2] = struct.pack(">H", c)
        print("  crc16 block 0x%X -> 0x%04X" % (b["start"], c))
    # layer 3: file CRC-32
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    w = len(m.group(1)); d[m.start(1):m.end(1)] = ("%0*X" % (w, fc)).encode()
    print("  crc32 file -> 0x%08X" % fc)

    outp = os.path.join(OUTD, "JV6T-14C094-AD_pwpck-bcm+poke.VBF")
    open(outp, "wb").write(d)
    h = hashlib.sha256(bytes(d)).hexdigest()
    print("\nWROTE", outp, "\n  sha256", h)
    json.dump(dict(vbf=outp, sha256=h,
                   pwpck_cave1=pw["cave1"], pwpck_cave2=pw["cave2"],
                   peek_cave=pk["cave_addr"], rs_cave=rs["cave_addr"],
                   arm_byte=pw["arm_byte"], poke=rs.get("poke"), sum8=new, crc32=fc),
              open(os.path.join(OUTD, "build_info_combined.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
