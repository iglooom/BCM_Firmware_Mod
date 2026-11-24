#!/usr/bin/env python3
"""TEST build: combined-accfix-rkelock-bscurrent-tpmsraw + lockless native RS.

Five in-place byte edits inside the state-6 (idle) arm of APP_rs_seq_machine
@0x0ADE12 (JV6T-14C094-AD).  No hook, no cave, no scratch RAM.

  0x0ADF50  e_lbz r0,0x16(r4)  -> e_lbz r0,-0x593C(r5)   read RS session latch
                                  0x400095EC-0x593C = 0x40003CB0 (was cfg 0x8116)
  0x0ADF54  se_cmpi r0,0x1     -> se_cmpi r0,0x0
  0x0ADF56  e_beq  0xAE096     -> e_bne  0xAE096          session active -> stock idle
  0x0ADF62  se_cmpi r0,0x1     -> se_cmpi r0,0x8          arm on RS (enum 8), not LOCK
  0x0ADF92  se_li r0,0x7       -> se_li r0,0x2            idle -> state 2 (= stock
                                                          state after LOCK + 1st RS frame)

Encodings produced by Ghidra's VLE assembler (contextreg 0x20000000) and
re-checked by 02_verify.py.  Base = the on-vehicle-proven combined VBF; every
edit is guarded by its expected OEM bytes.  Repairs sum8 -> CRC16 -> CRC32.
"""
import hashlib
import os
import re
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
BASE = os.path.join(ROOT, "work", "combined-accfix-rkelock-bscurrent-tpmsraw",
                    "JV6T-14C094-AD_combined-accfix-rkelock-bscurrent-tpmsraw.VBF")
BASE_SHA = "c47b962d9facc95ad9a9e95e4915cb272167fbcbe34f521603ede1081a0845e1"
OUT = os.path.join(HERE, "JV6T-14C094-AD_combined-accfix-rkelock-bscurrent-tpmsraw-locklessrs.VBF")

EDITS = [  # (addr, OEM bytes, new bytes, text)
    (0x0ADF50, "30040016", "3005A6C4", "e_lbz r0,-0x593c(r5)"),
    (0x0ADF54, "2A10", "2A00", "se_cmpi r0,0x0"),
    (0x0ADF56, "7A120140", "7A020140", "e_bne cr0,0x000ae096"),
    (0x0ADF62, "2A10", "2A80", "se_cmpi r0,0x8"),
    (0x0ADF92, "4870", "4820", "se_li r0,0x2"),
]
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


def main():
    raw = open(BASE, "rb").read()
    h = hashlib.sha256(raw).hexdigest()
    assert h == BASE_SHA, "unexpected base VBF %s" % h
    d = bytearray(raw)
    ds, blocks = parse(d)
    for fa, oem, new, txt in EDITS:
        o = fo(blocks, fa)
        oem, new = bytes.fromhex(oem), bytes.fromhex(new)
        got = bytes(d[o:o + len(oem)])
        assert got == oem, "0x%X expected %s got %s" % (fa, oem.hex(), got.hex())
        d[o:o + len(new)] = new
        print("  0x%06X %s -> %s  %s" % (fa, oem.hex().upper(), new.hex().upper(), txt))
    o = fo(blocks, SUM8_AT)
    old = struct.unpack_from(">H", d, o)[0]
    assert old == sum8(raw, blocks), "base sum8 does not verify -- wrong layout?"
    new = sum8(d, blocks)
    struct.pack_into(">H", d, o, new)
    print("  sum8 0x%04X -> 0x%04X" % (old, new))
    for b in blocks:
        d[b["crcoff"]:b["crcoff"] + 2] = struct.pack(
            ">H", crc16(bytes(d[b["dataoff"]:b["dataoff"] + b["length"]])))
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(d[:ds]))
    assert m, "file_checksum not found in header"
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    d[m.start(1):m.end(1)] = ("%0*X" % (len(m.group(1)), fc)).encode()
    print("  file_crc32 -> 0x%08X" % fc)
    open(OUT, "wb").write(bytes(d))
    print("WROTE", OUT)
    print("sha256", hashlib.sha256(bytes(d)).hexdigest())


if __name__ == "__main__":
    main()
