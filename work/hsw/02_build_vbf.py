#!/usr/bin/env python3
"""HSW-R3: r1 + heated-steering-wheel + inhibit fix (cave3 @0x119E00, branch @0x64B70), application VBF.

Base = release/r1/JV6T-14C094-AD_r1.VBF (the image on the car, sha-guarded).  Applies
work/hsw/patch_blobs.json (from 01_build_caves.py):

  * cave1 @0x119000 / cave2 @0x119800: r1 caves + HSW block in the 0x280 emit gate.  Guard: the
    bytes being replaced are exactly r1's caves (work/combined-.../patch_blobs.json) followed by 0xFF.
  * hooks @0xFC2C2 / 0xFC440: must already be r1's (unchanged).
  * 11 in-place edits (power-pack '== 8' -> '>= 5' x5, 0x180 -> 0x40003048 store -> no-op).
    Guard: OEM bytes.

Repairs sum8 -> CRC16 per block -> file CRC32 (order per AGENTS.md).
"""
import hashlib
import json
import os
import re
import struct
import zlib

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "hsw")
BASE = os.path.join(ROOT, "release", "r1", "JV6T-14C094-AD_r1.VBF")
BASE_SHA = "1d17b352d6c7326685dd2ed26ffc9e7ef4665443a0d096c0a0f7ce8a2c5b69e5"
R1_BLOBS = os.path.join(ROOT, "work", "combined-accfix-rkelock-bscurrent-tpmsraw", "patch_blobs.json")
OUT = os.path.join(HERE, "JV6T-14C094-AD_r1-hsw.VBF")
SUM8_AT = 0x13FFFE


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    j = d.find(b"{", d.find(b"header"))
    depth = 0
    while j < len(d):
        if d[j] == 0x7B:
            depth += 1
        elif d[j] == 0x7D:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise RuntimeError("header end not found")


def parse(d):
    off = hdr_end(d)
    while d[off] in (0x0D, 0x0A, 0x20, 0x09):
        off += 1
    ds, p, blocks = off, off, []
    while p + 8 <= len(d):
        s, ln = struct.unpack(">II", d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d):
            break
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p += 8 + ln + 2
    assert p == len(d), "trailing bytes after last block"
    return ds, blocks


def fo(blocks, fa):
    for b in blocks:
        if b["start"] <= fa < b["start"] + b["length"]:
            return b["dataoff"] + fa - b["start"]
    raise AssertionError("0x%X not in any block" % fa)


def sum8(d, blocks):
    flat = bytearray(b"\xFF" * (0x140000 - 0x10000))
    for b in blocks:
        if 0x10000 <= b["start"] < 0x140000:
            flat[b["start"] - 0x10000:b["start"] - 0x10000 + b["length"]] = \
                d[b["dataoff"]:b["dataoff"] + b["length"]]
    return sum(flat[:SUM8_AT - 0x10000]) & 0xFFFF


def put(d, blocks, fa, old, new, what):
    o = fo(blocks, fa)
    assert fo(blocks, fa + len(new) - 1) == o + len(new) - 1, "%s crosses a block edge" % what
    got = bytes(d[o:o + len(old)])
    assert got == old, "%s @0x%X: expected %s... got %s..." % (what, fa, old[:8].hex(), got[:8].hex())
    d[o:o + len(new)] = new


def main():
    raw = open(BASE, "rb").read()
    assert hashlib.sha256(raw).hexdigest() == BASE_SHA, "base is not r1"
    pb = json.load(open(os.path.join(HERE, "patch_blobs.json")))
    r1 = json.load(open(R1_BLOBS))
    d = bytearray(raw)
    ds, blocks = parse(d)

    for k, ck in (("c1", "cave1"), ("c2", "cave2")):
        new, old = bytes(pb[k]), bytes(r1[k])
        assert pb[ck] == r1[ck]
        n = max(len(new), len(old))
        exp = old + b"\xFF" * (n - len(old))
        put(d, blocks, pb[ck], exp, new + b"\xFF" * (n - len(new)), k)   # shorter cave: erase r1's rest
        print("  %s @0x%X  %d -> %d bytes" % (k, pb[ck], len(old), len(new)))
    for k, ak in (("h1", "hook1"), ("h2", "hook2")):
        assert pb[k] == r1[k] and pb[ak] == r1[ak]
        o = fo(blocks, pb[ak])
        assert bytes(d[o:o + 4]) == bytes(pb[k]), "%s not present in r1" % k
    c3 = bytes(pb["c3"])
    put(d, blocks, pb["cave3"], b"\xFF" * len(c3), c3, "cave3")
    print("  cave3 @0x%X  %d bytes" % (pb["cave3"], len(c3)))
    for e in pb["edits"]:
        put(d, blocks, e["addr"], bytes.fromhex(e["oem"]), bytes.fromhex(e["new"]), "edit")
        print("  0x%06X %s -> %s  %s" % (e["addr"], e["oem"], e["new"], e["asm"]))

    o = fo(blocks, SUM8_AT)
    old = struct.unpack_from(">H", d, o)[0]
    assert old == sum8(raw, blocks), "base sum8 does not verify"
    new = sum8(d, blocks)
    struct.pack_into(">H", d, o, new)
    print("  sum8 0x%04X -> 0x%04X" % (old, new))
    for b in blocks:
        d[b["crcoff"]:b["crcoff"] + 2] = struct.pack(
            ">H", crc16(bytes(d[b["dataoff"]:b["dataoff"] + b["length"]])))
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    assert m, "file_checksum not found"
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    d[m.start(1):m.end(1)] = ("%0*X" % (len(m.group(1)), fc)).encode()
    print("  file_crc32 -> 0x%08X" % fc)
    out = OUT.replace(".VBF", "-debug.VBF") if pb.get("debug") else OUT
    other = OUT if pb.get("debug") else OUT.replace(".VBF", "-debug.VBF")
    if os.path.exists(other):
        os.remove(other)                       # keep exactly one image in the folder
    open(out, "wb").write(bytes(d))
    print("WROTE", out, "(DEBUG: MS 0x281 = HSW internals, no TPMS)" if pb.get("debug") else "")
    print("sha256", hashlib.sha256(bytes(d)).hexdigest())


if __name__ == "__main__":
    main()
