#!/usr/bin/env python3
"""Reproduce BCM firmware release r1 from pinned OEM inputs and byte-compare.

    python3 release/r1/reproduce.py            # check only (default, writes nothing)
    python3 release/r1/reproduce.py --write    # (re)generate the release artifacts

Inputs (all hash-pinned):
  JV6T-14C094-AD.VBF                       OEM application VBF (repo root)
  work/flash_merged.bin                    OEM flat image (F124 @0xC000, app @0x10000, F10A @0x140000)
  release/r1/inputs/combined_patch_blobs.json   hook/cave blobs of the 4 TX-mailbox mods

Steps (identical to the shipped pipeline, re-implemented here so the release is
self-checking without Ghidra):
  1. OEM VBF + combined blobs     -> combined-accfix-rkelock-bscurrent-tpmsraw (sha c47b962d...)
  2. + 5 lockless-RS byte edits    -> r1 VBF
  every edit guarded by expected original bytes; integrity repaired
  sum8 -> per-block CRC-16 -> file CRC-32
  3. r1 app block overlaid on flash_merged.bin -> r1 merged image
"""
import hashlib
import json
import os
import re
import struct
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

OEM_VBF = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OEM_VBF_SHA = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"
OEM_IMG = os.path.join(ROOT, "work", "flash_merged.bin")
OEM_IMG_SHA = "172922b7abc756d9985d59c9359a3c3c077b884f28df96d4ed9273720b84133a"
BLOBS = os.path.join(HERE, "inputs", "combined_patch_blobs.json")
COMBINED_SHA = "c47b962d9facc95ad9a9e95e4915cb272167fbcbe34f521603ede1081a0845e1"

OUT_VBF = os.path.join(HERE, "JV6T-14C094-AD_r1.VBF")
OUT_BIN = os.path.join(HERE, "JV6T-14C094-AD_r1_merged.bin")

APP_LO, APP_HI = 0x10000, 0x140000
SUM8_AT = 0x13FFFE

# lockless native remote start: (address, original bytes, new bytes, meaning)
LOCKLESS = [
    (0x0ADF50, "30040016", "3005A6C4", "e_lbz r0,-0x593c(r5)  read RS session latch 0x40003CB0"),
    (0x0ADF54, "2A10", "2A00", "se_cmpi r0,0x0"),
    (0x0ADF56, "7A120140", "7A020140", "e_bne 0xAE096        session active -> stock idle"),
    (0x0ADF62, "2A10", "2A80", "se_cmpi r0,0x8        arm on RS (enum 8) instead of LOCK (1)"),
    (0x0ADF92, "4870", "4820", "se_li r0,0x2          idle -> state 2 (skip LOCK states 7/8)"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def parse(d):
    j = d.find(b"{", d.find(b"header"))
    depth = 0
    while True:
        depth += {0x7B: 1, 0x7D: -1}.get(d[j], 0)
        j += 1
        if depth == 0:
            break
    while d[j] in (0x0D, 0x0A, 0x20, 0x09):
        j += 1
    ds, p, blocks = j, j, []
    while p + 8 <= len(d):
        s, ln = struct.unpack(">II", d[p:p + 8])
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p += 8 + ln + 2
    assert p == len(d), "VBF has trailing bytes"
    return ds, blocks


def fo(blocks, fa):
    for b in blocks:
        if b["start"] <= fa < b["start"] + b["length"]:
            return b["dataoff"] + fa - b["start"]
    raise AssertionError("0x%X not inside any VBF block" % fa)


def flat_app(d, blocks):
    img = bytearray(b"\xFF" * (APP_HI - APP_LO))
    for b in blocks:
        img[b["start"] - APP_LO:b["start"] - APP_LO + b["length"]] = d[b["dataoff"]:b["dataoff"] + b["length"]]
    return img


def sum8(d, blocks):
    return sum(flat_app(d, blocks)[:SUM8_AT - APP_LO]) & 0xFFFF


def patch(d, blocks, fa, old, new):
    o = fo(blocks, fa)
    got = bytes(d[o:o + len(old)])
    assert got == old, "0x%X: expected %s, found %s" % (fa, old.hex(), got.hex())
    d[o:o + len(new)] = new


def repair(d, ds, blocks):
    struct.pack_into(">H", d, fo(blocks, SUM8_AT), sum8(d, blocks))
    for b in blocks:
        struct.pack_into(">H", d, b["crcoff"], crc16(d[b["dataoff"]:b["dataoff"] + b["length"]]))
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    assert m, "file_checksum missing"
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    d[m.start(1):m.end(1)] = ("%0*X" % (len(m.group(1)), fc)).encode()


def verify_vbf(d):
    ds, blocks = parse(d)
    for b in blocks:
        assert struct.unpack_from(">H", d, b["crcoff"])[0] == crc16(d[b["dataoff"]:b["dataoff"] + b["length"]]), \
            "CRC16 block 0x%X" % b["start"]
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    assert int(m.group(1), 16) == zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF, "file CRC32"
    assert struct.unpack_from(">H", d, fo(blocks, SUM8_AT))[0] == sum8(d, blocks), "internal sum8"
    return blocks


def build():
    oem = open(OEM_VBF, "rb").read()
    assert sha(oem) == OEM_VBF_SHA, "OEM VBF hash mismatch"
    d = bytearray(oem)
    ds, blocks = parse(d)
    verify_vbf(d)

    bl = json.load(open(BLOBS))
    for at, new, old in ((bl["hook1"], bl["h1"], bl["oem_h1"]), (bl["hook2"], bl["h2"], bl["oem_h2"]),
                         (bl["cave1"], bl["c1"], [0xFF] * len(bl["c1"])),
                         (bl["cave2"], bl["c2"], [0xFF] * len(bl["c2"]))):
        patch(d, blocks, at, bytes(old), bytes(new))
    repair(d, ds, blocks)
    assert sha(d) == COMBINED_SHA, "step 1 does not reproduce the combined build: %s" % sha(d)
    print("  step 1 combined build reproduced  %s" % sha(d)[:16])

    for fa, old, new, _ in LOCKLESS:
        patch(d, blocks, fa, bytes.fromhex(old), bytes.fromhex(new))
    repair(d, ds, blocks)
    verify_vbf(d)
    print("  step 2 lockless-RS applied        %s" % sha(d)[:16])

    # merged flat image: OEM flash_merged.bin with the app region replaced
    img = bytearray(open(OEM_IMG, "rb").read())
    assert sha(img) == OEM_IMG_SHA, "flash_merged.bin hash mismatch"
    oem_ds, oem_blocks = parse(bytearray(oem))
    assert img[APP_LO:APP_HI] == flat_app(bytearray(oem), oem_blocks), \
        "flash_merged.bin app region is not the OEM VBF -- wrong base image"
    img[APP_LO:APP_HI] = flat_app(d, blocks)
    print("  step 3 merged image built         %s" % sha(img)[:16])
    return bytes(d), bytes(img)


def main():
    write = "--write" in sys.argv[1:]
    vbf, img = build()
    if write:
        open(OUT_VBF, "wb").write(vbf)
        open(OUT_BIN, "wb").write(img)
        print("WROTE", OUT_VBF, "\nWROTE", OUT_BIN)
        return 0
    ok = True
    for path, want in ((OUT_VBF, vbf), (OUT_BIN, img)):
        have = open(path, "rb").read() if os.path.exists(path) else b""
        same = have == want
        ok &= same
        print("  [%s] %s  %s" % ("MATCH" if same else "DIFFER", os.path.basename(path), sha(want)))
    print("RESULT:", "REPRODUCED" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
