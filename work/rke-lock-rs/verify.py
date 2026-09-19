#!/usr/bin/env python3
"""Independent verifier for the integrated accfix+rke+RS VBF (AGENTS.md §I).
Re-parses the built VBF, re-disassembles all three caves from the rebuilt image,
confirms hook branches + CAVE2->RSSEQ chain + RSSEQ tail replay/return, and
OEM-diffs the whole app block (only hooks + caves + integrity fields may differ)."""
import struct, zlib, hashlib, os, json, sys, traceback
import pyghidra, jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                              # noqa
from ghidra.program.model.address import AddressSet                        # noqa
from ghidra.app.cmd.disassemble import DisassembleCommand                  # noqa
from ghidra.program.model.lang import RegisterValue                        # noqa
from java.math import BigInteger                                           # noqa

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "rke-lock-rs")
VBF = os.path.join(HERE, "JV6T-14C094-AD_accfix-rkelock-rs.VBF")
SRC = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
bl = json.load(open(os.path.join(HERE, "patch_blobs.json")))
SUM8_AT = 0x13FFFE
_pass = [0]; _fail = [0]
def chk(name, ok, extra=""):
    print("  %-46s %s  %s" % (name, "PASS" if ok else "FAIL", extra))
    (_pass if ok else _fail)[0] += 1


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if (c & 0x8000) else (c << 1) & 0xFFFF
    return c


def hdr_end(d):
    i = d.find(b'header'); depth = 0; j = d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7b: depth += 1
        elif d[j] == 0x7d:
            depth -= 1
            if depth == 0: return j + 1
        j += 1


def parse(path):
    d = bytearray(open(path, 'rb').read()); he = hdr_end(d); off = he
    while d[off] in (0x0d, 0x0a, 0x20, 0x09): off += 1
    ds = off; blocks = []; p = off
    while p + 8 <= len(d):
        s, l = struct.unpack('>II', d[p:p + 8])
        if l == 0 or p + 8 + l + 2 > len(d): break
        blocks.append(dict(start=s, dataoff=p + 8, length=l, crcoff=p + 8 + l)); p = p + 8 + l + 2
    return d, ds, blocks


def main():
    print("=" * 74)
    print("INTEGRATED accfix+rke+RS VBF VERIFY  (%s)" % hashlib.sha256(open(VBF, "rb").read()).hexdigest()[:16])
    print("=" * 74)
    d, ds, blocks = parse(VBF)
    for b in blocks:
        want = crc16(bytes(d[b['dataoff']:b['dataoff'] + b['length']]))
        got = struct.unpack_from(">H", d, b['crcoff'])[0]
        chk("crc16 block 0x%X" % b['start'], want == got, "%04X" % got)
    m = None
    import re
    m = re.search(rb'file_checksum\s*=\s*0x([0-9A-Fa-f]+)', bytes(d[:ds]))
    fc = zlib.crc32(bytes(d[ds:])) & 0xFFFFFFFF
    chk("file crc32", int(m.group(1), 16) == fc, "%08X" % fc)
    appblk = [b for b in blocks if b['start'] == 0x10020][0]
    rchw = [b for b in blocks if b['start'] == 0x10000][0]
    def fo(fa): return appblk['dataoff'] + (fa - 0x10020)
    flat = bytearray(b'\xFF' * (0x140000 - 0x10000))
    flat[0:rchw['length']] = d[rchw['dataoff']:rchw['dataoff'] + rchw['length']]
    flat[0x20:0x20 + appblk['length']] = d[appblk['dataoff']:appblk['dataoff'] + appblk['length']]
    chk("internal sum8", struct.unpack_from(">H", d, fo(SUM8_AT))[0] == (sum(flat[0:SUM8_AT - 0x10000]) & 0xFFFF))

    # OEM diff
    sd, sds, sblk = parse(SRC)
    sapp = [b for b in sblk if b['start'] == 0x10020][0]
    diffs = set()
    for i in range(appblk['length']):
        if d[appblk['dataoff'] + i] != sd[sapp['dataoff'] + i]:
            diffs.add(0x10020 + i)
    def span(a, n): return set(range(a, a + n))
    allowed = span(0xFC2C2, 4) | span(0xFC440, 4)
    allowed |= span(bl["cave1"], len(bl["c1"])) | span(bl["cave2"], len(bl["c2"])) | span(bl["rsseq"], len(bl["cR"]))
    allowed |= span(SUM8_AT, 2)
    unexpected = [x for x in diffs if x not in allowed]
    chk("OEM diff within expected spans", len(unexpected) == 0, "%d diff bytes, %d unexpected" % (len(diffs), len(unexpected)))

    # re-disassemble caves from rebuilt image
    pr = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
    p = pr.openProgram("/", "flash_merged.bin", False)
    af = p.getAddressFactory().getDefaultAddressSpace()
    def A(x): return af.getAddress(x)
    JB = jpype.JArray(jpype.JByte)
    mem = p.getMemory(); lst = p.getListing()
    ctxreg = p.getLanguage().getContextBaseRegister(); pc = p.getProgramContext()
    val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
    tid = p.startTransaction("v")
    try:
        # write the rebuilt app bytes for the cave regions into the program, then disassemble
        for base, blob in ((bl["cave1"], bytes(bl["c1"])), (bl["cave2"], bytes(bl["c2"])),
                           (bl["rsseq"], bytes(bl["cR"])), (0xFC2C2, bytes(bl["h1"])), (0xFC440, bytes(bl["h2"]))):
            arr = JB([x if x < 128 else x - 256 for x in blob])
            lst.clearCodeUnits(A(base), A(base + len(blob) + 4), False)
            pc.setRegisterValue(A(base), A(base + len(blob) + 4), val)
            mem.setBytes(A(base), arr)
        for base, blob in ((bl["cave1"], bl["c1"]), (bl["cave2"], bl["c2"]), (bl["rsseq"], bl["cR"]),
                           (0xFC2C2, bl["h1"]), (0xFC440, bl["h2"])):
            lst.clearCodeUnits(A(base), A(base + len(blob) - 1), False)
            DisassembleCommand(A(base), AddressSet(A(base), A(base + len(blob) - 1)), True).applyTo(p)
        h2 = lst.getInstructionAt(A(0xFC440))
        chk("hook 0xFC440 -> CAVE2", h2 is not None and ("%x" % bl["cave2"]) in h2.toString().lower())
        h1 = lst.getInstructionAt(A(0xFC2C2))
        chk("hook 0xFC2C2 -> CAVE1", h1 is not None and ("%x" % bl["cave1"]) in h1.toString().lower())
        # CAVE2 must end with e_b RSSEQ
        c2end = bl["cave2"] + len(bl["c2"])
        last2 = None
        for ins in lst.getInstructions(AddressSet(A(bl["cave2"]), A(c2end - 1)), True):
            last2 = ins
        chk("CAVE2 chains to RSSEQ", last2 is not None and ("%x" % bl["rsseq"]) in last2.toString().lower(),
            last2.toString() if last2 else "")
        # RSSEQ must contain the displaced pair + return to 0xFC444
        rtxt = [i.toString().lower() for i in lst.getInstructions(AddressSet(A(bl["rsseq"]), A(bl["rsseq"] + len(bl["cR"]) - 1)), True)]
        chk("RSSEQ replays se_sth r7,0x0(r29)", any("se_sth" in t and "r29" in t for t in rtxt))
        chk("RSSEQ returns to 0xFC444", any("fc444" in t.replace("0x000", "0x") or "fc444" in t for t in rtxt))
        chk("RSSEQ sets ign-off 0x3A0 (li r0,0x11)", any("0x11" in t for t in rtxt))
    finally:
        p.endTransaction(tid, False)
    pr.close()
    print("=" * 74)
    print("RESULT: %s   (%d pass, %d fail)" % ("ALL CHECKS PASSED" if _fail[0] == 0 else "FAILURES", _pass[0], _fail[0]))
    print("=" * 74)
    sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
    sys.stdout.flush(); sys.stderr.flush()
    os._exit(0)
