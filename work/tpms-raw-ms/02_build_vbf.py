#!/usr/bin/env python3
"""tpms-raw-ms: patch the BCM APP VBF so the RAW (pre-barometric-compensation)
TPMS pressure and temperature are transmitted on MS-CAN 0x281.

APP/EXE block only.  Hooks 0xFC2C2 (packer1) + 0xFC440 (packer2).
Caves 0x118800 / 0x118C00.  No scratch RAM (the cave is stateless: every value
is read from the live per-corner banks at pack time).
Repairs internal sum8@0x13FFFE + every block CRC16 + file CRC32, in that order.

Run 01_build_caves.py first (writes patch_blobs.json next to this script).

NOTE: the cave addresses are clear of acc-fix/rke-lock (0x117100/0x117400),
bscurrent-ms (0x118000/0x118200) and pwpck/pwmde (0x11A400/0x11A500) -- but all
of them hook the SAME two packer sites, so only one mod's hook can own
0xFC2C2/0xFC440 in a given image.  This builds OEM + this mod alone.
"""
import struct
import zlib
import hashlib
import os
import shutil
import json
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
BK = os.path.join(ROOT, "work", "backups")

bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
c1, h1 = bytes(bl["c1"]), bytes(bl["h1"])
c2, h2 = bytes(bl["c2"]), bytes(bl["h2"])
CAVE1, CAVE2 = bl["cave1"], bl["cave2"]
HOOK1, HOOK2 = bl["hook1"], bl["hook2"]
oem_h1, oem_h2 = bytes(bl["oem_h1"]), bytes(bl["oem_h2"])

EDITS = [(HOOK1, h1, oem_h1),
         (HOOK2, h2, oem_h2),
         (CAVE1, c1, b"\xFF" * len(c1)),
         (CAVE2, c2, b"\xFF" * len(c2))]


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    i = d.find(b'header')
    depth = 0
    j = d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7B:
            depth += 1
        elif d[j] == 0x7D:
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise RuntimeError("header end not found")


def parse(path):
    d = bytearray(open(path, 'rb').read())
    off = hdr_end(d)
    while d[off] in (0x0D, 0x0A, 0x20, 0x09):
        off += 1
    ds = off
    blocks = []
    p = off
    while p + 8 <= len(d):
        s, ln = struct.unpack('>II', d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d):
            break
        blocks.append(dict(start=s, dataoff=p + 8, length=ln, crcoff=p + 8 + ln))
        p = p + 8 + ln + 2
    return d, ds, blocks


app = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
h_app = hashlib.sha256(open(app, 'rb').read()).hexdigest()
assert h_app.startswith("1569cde589ec546f"), "unexpected OEM VBF hash %s" % h_app
os.makedirs(BK, exist_ok=True)
bpath = os.path.join(BK, os.path.basename(app) + ".orig_%s" % h_app[:12])
if not os.path.exists(bpath):
    shutil.copy2(app, bpath)

d, ds, blocks = parse(app)
appblk = [b for b in blocks if b['start'] == 0x10020][0]
rchw = [b for b in blocks if b['start'] == 0x10000][0]


def fo(fa):
    assert 0x10020 <= fa < 0x10020 + appblk['length'], "0x%X outside app block" % fa
    return appblk['dataoff'] + (fa - 0x10020)


assert CAVE1 + len(c1) <= CAVE2, "cave overlap"
assert CAVE2 + len(c2) < 0x13FFFE, "cave2 outside the sum8 range"
for fa, newb, expect in EDITS:
    o = fo(fa)
    got = bytes(d[o:o + len(expect)])
    assert got == expect, "at 0x%X expected %s got %s" % (fa, expect.hex(), got.hex())
    d[o:o + len(newb)] = newb
    print("  patched 0x%06X (%d B)" % (fa, len(newb)))

# Layer 1: internal sum8 over 0x10000..0x13FFFE of the flat app image
flat = bytearray(b'\xFF' * (0x140000 - 0x10000))
flat[0:rchw['length']] = d[rchw['dataoff']:rchw['dataoff'] + rchw['length']]
flat[0x20:0x20 + appblk['length']] = d[appblk['dataoff']:appblk['dataoff'] + appblk['length']]
o = fo(0x13FFFE)
old = struct.unpack_from(">H", d, o)[0]
new = sum(flat[0:0x13FFFE - 0x10000]) & 0xFFFF
struct.pack_into(">H", d, o, new)
print("  sum8 0x%04X -> 0x%04X" % (old, new))

# Layer 2: per-block CRC16
for b in blocks:
    d[b['crcoff']:b['crcoff'] + 2] = struct.pack(
        '>H', crc16(bytes(d[b['dataoff']:b['dataoff'] + b['length']])))

# Layer 3: file CRC32 in the header
m = re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', bytes(d[:ds]))
fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
w = len(m.group(1))
d[m.start(1):m.end(1)] = ("%0*X" % (w, fc)).encode()
print("  file_crc32 -> 0x%08X" % fc)

outp = os.path.join(HERE, "JV6T-14C094-AD_tpms-raw-ms.VBF")
open(outp, 'wb').write(bytes(d))
print("WROTE", outp)
print("sha256", hashlib.sha256(bytes(d)).hexdigest())
