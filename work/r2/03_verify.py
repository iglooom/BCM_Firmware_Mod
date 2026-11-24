#!/usr/bin/env python3
"""Verify the r2 VBF (r1 + HSW status + CTA haptic).

  V1  integrity: every block CRC-16, file CRC-32, internal sum8
  V2  diff vs release r1 limited to the two cave spans + sum8 + CRC fields + header CRC
  V3a r1+HSW preserved: the r2 caves, disassembled from the ARTIFACT, equal the on-car HSW
      build's caves (work/hsw, sha-pinned) instruction by instruction up to its DONE, except
      branches to that DONE, which must now target the new DONE or (exactly one, the tpms gate
      miss) the CTA block
  V3b CTA preserved: the CTA block + shared tail equal the on-car CTA test build's
      (work/cta-haptic, sha-pinned) instruction by instruction, branch targets compared
      relative to the block start
  V4  P-code EMULATION of the artifact's cave bytes (both caves) against an independent model:
      every CTA scenario of the test build, plus HSW status (0x280 d0 b6 follows the LIN 0x32
      nibble, bscurrent d0/d1 copied, b6 cleared when the nibble is 0), plus controls.
Exit 1 on any FAIL.
"""
import hashlib
import importlib.util
import json
import os
import sys
import traceback

sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/home/gl/Projects/ford/BCM/Research"
OUT = os.path.join(HERE, "JV6T-14C094-AD_r2.VBF")
HSW_VBF = os.path.join(ROOT, "work", "hsw", "JV6T-14C094-AD_r1-hsw.VBF")
HSW_SHA = "acd9f0b51f44d14727c0f895a1f697cad78d9663088b68575c78b1a79c7034b1"
HSW_BLOBS = os.path.join(ROOT, "work", "hsw", "patch_blobs.json")
CTA_VBF = os.path.join(ROOT, "work", "cta-haptic", "JV6T-14C094-AD_r2test-ctahaptic.VBF")
CTA_SHA = "6fabdb4472b92d28a74856a1e70bb3b65da05b2fc1617fd8c69e79c82daa60af"
CTA_BLOBS = os.path.join(ROOT, "work", "cta-haptic", "patch_blobs.json")
R1_VBF = os.path.join(ROOT, "release", "r1", "JV6T-14C094-AD_r1.VBF")
R1_BLOBS = os.path.join(ROOT, "release", "r1", "inputs", "combined_patch_blobs.json")
spec = importlib.util.spec_from_file_location("r1rep", os.path.join(ROOT, "release", "r1", "reproduce.py"))
assert spec and spec.loader
r1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r1)

NB = json.load(open(os.path.join(HERE, "patch_blobs.json")))
OB = json.load(open(R1_BLOBS))
HB = json.load(open(HSW_BLOBS))
TB = json.load(open(CTA_BLOBS))
C = NB["cta"]
FAILS = []


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        FAILS.append(msg)


# ------------------------------------------------------------------ V1 / V2
new = bytearray(open(OUT, "rb").read())
old = bytearray(open(R1_VBF, "rb").read())
print("artifact sha256", hashlib.sha256(new).hexdigest())
try:
    blocks = r1.verify_vbf(new)
    check(True, "V1 block CRC-16 x%d, file CRC-32, internal sum8" % len(blocks))
except AssertionError as e:
    check(False, "V1 integrity: %s" % e)
    blocks = r1.parse(new)[1]
ds_new, _ = r1.parse(new)
ds_old, oblocks = r1.parse(old)
check(len(new) == len(old) and ds_new == ds_old, "V2 same length and header size as r1")
allowed = set()
for k in ("1", "2"):
    o = r1.fo(blocks, NB["cave" + k])
    allowed |= set(range(o, o + len(NB["c" + k])))
o = r1.fo(blocks, 0x13FFFE)
allowed |= {o, o + 1}
for b in blocks:
    allowed |= {b["crcoff"], b["crcoff"] + 1}
diff = [i for i in range(len(new)) if new[i] != old[i]]
hdr = [i for i in diff if i < ds_new]
body = [i for i in diff if i >= ds_new]
stray = [i for i in body if i not in allowed]
check(not stray, "V2 body diff vs r1: %d bytes, all inside caves/sum8/CRC16 (stray=%d)" % (len(body), len(stray)))
hdr_txt = bytes(new[:ds_new]).decode("latin-1")
ok_hdr = all(new[i:i + 1].decode("latin-1") in "0123456789ABCDEFabcdef" for i in hdr)
check(ok_hdr and "file_checksum" in hdr_txt, "V2 header diff: %d hex digits (file_checksum only)" % len(hdr))


def flat(d, blks):
    return r1.flat_app(d, blks)


img = flat(new, blocks)


def app(fa, n):
    return bytes(img[fa - 0x10000:fa - 0x10000 + n])


for name, path, sha, blobs in (("HSW", HSW_VBF, HSW_SHA, HB), ("CTA", CTA_VBF, CTA_SHA, TB)):
    vb = bytearray(open(path, "rb").read())
    sb = r1.parse(vb)[1]
    fimg = flat(vb, sb)
    okb = hashlib.sha256(vb).hexdigest() == sha and all(
        bytes(fimg[blobs["cave" + k] - 0x10000:blobs["cave" + k] - 0x10000 + len(blobs["c" + k])]) == bytes(blobs["c" + k])
        for k in ("1", "2"))
    check(okb, "V2 reference %s build: sha pinned (%s...), its blobs are the caves in that VBF" % (name, sha[:12]))
for k in ("1", "2"):
    check(app(NB["cave" + k], len(NB["c" + k])) == bytes(NB["c" + k]), "V2 cave%s bytes in artifact == patch_blobs" % k)
    check(app(NB["hook" + k], 4) == bytes(NB["h" + k]), "V2 hook%s = e_b cave%s (unchanged from r1)" % (k, k))

# ------------------------------------------------------------------ Ghidra
import pyghidra  # noqa: E402
import jpype     # noqa: E402
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                    # noqa: E402
from ghidra.program.model.address import AddressSet              # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand        # noqa: E402
from ghidra.program.model.lang import RegisterValue              # noqa: E402
from ghidra.app.emulator import EmulatorHelper                   # noqa: E402
from ghidra.util.task import TaskMonitor                         # noqa: E402
from java.math import BigInteger                                 # noqa: E402

JB = jpype.JArray(jpype.JByte)


def jb(bs):
    return JB([b if b < 128 else b - 256 for b in bs])


project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
A = program.getAddressFactory().getDefaultAddressSpace().getAddress
listing, mem = program.getListing(), program.getMemory()
ctxreg = program.getLanguage().getContextBaseRegister()
VLE = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))


def place(base, blob):
    end = base + len(blob) - 1
    listing.clearCodeUnits(A(base), A(end), False)
    program.getProgramContext().setRegisterValue(A(base), A(end), VLE)
    mem.setBytes(A(base), jb(blob))
    DisassembleCommand(A(base), AddressSet(A(base), A(end)), True).applyTo(program)
    out = []
    a = base
    while a <= end:
        ins = listing.getInstructionAt(A(a))
        assert ins is not None, "undecodable at 0x%X" % a
        flows = [int(f.getOffset()) for f in ins.getFlows()]
        out.append((a, ins.getMnemonicString(), str(ins), flows))
        a += ins.getLength()
    return out


TAIL = 24          # e_lwz x3 + e_add16i + displaced OEM + e_b return = 24 B in both caves


def v3(k, old_list, new_list, old_len, new_len):
    base = NB["cave" + k]
    o_done, n_done = base + old_len - TAIL, base + new_len - TAIL
    n_cta = o_done + 4
    om = {a: (m, s, f) for a, m, s, f in old_list if a < o_done}
    nm = {a: (m, s, f) for a, m, s, f in new_list if a < o_done}
    same_keys = set(om) == set(nm)
    bad, to_cta, retarget = [], 0, 0
    for a in sorted(om):
        if a not in nm:
            continue
        (m1, s1, f1), (m2, s2, f2) = om[a], nm[a]
        if s1 == s2:
            continue
        if m1 == m2 and f1 == [o_done] and f2 in ([n_done], [n_cta]):
            to_cta += f2 == [n_cta]
            retarget += f2 == [n_done]
            continue
        bad.append((hex(a), s1, s2))
    at = [x for x in new_list if x[0] == o_done]
    closing = bool(at) and at[0][1] == "e_b" and at[0][3] == [n_done]
    check(same_keys and not bad and to_cta == 1 and closing,
          "V3a cave%s: %d r1+HSW instructions preserved; %d DONE branches retargeted, %d -> CTA, "
          "tpms close = e_b DONE (bad=%s)" % (k, len(om), retarget, to_cta, bad[:3]))


def v3b(k, test_list, test_start, new_list, new_start):
    def norm(lst, start):
        out = []
        for a, m, s, f in lst:
            if a < start:
                continue
            ret = NB["ret" + k]
            rel = [x if x == ret else x - start for x in f]
            out.append((a - start, m, s if not f else m, rel))
        return out
    t, n = norm(test_list, test_start), norm(new_list, new_start)
    # sanctioned r2 deviation: the episode cap (RUNMAX) constant only -- exactly one compare
    want_t = "e_cmpli cr0,r0,0x%x" % (TB["cta"]["runmax"] - 1)
    want_n = "e_cmpli cr0,r0,0x%x" % (C["runmax"] - 1)
    diffs = [(x, y) for x, y in zip(t, n) if x != y]
    sanctioned = (len(diffs) == 1 and diffs[0][0][2].lower().replace(" ", "") == want_t.replace(" ", "")
                  and diffs[0][1][2].lower().replace(" ", "") == want_n.replace(" ", "")
                  and diffs[0][0][:2] == diffs[0][1][:2])
    check(len(t) == len(n) and len(t) > 50 and (sanctioned or TB["cta"]["runmax"] == C["runmax"]),
          "V3b cave%s: CTA block + tail = %d instructions identical to the CTA test build (relative "
          "branch targets) except the one RUNMAX compare %s -> %s" % (k, len(n), want_t, want_n))


# ---------------------------------------------------------------- Python model
class Model:
    def __init__(s):
        s.alert = s.age = s.user = s.phase = s.hold = s.run = 0

    def cap(s, d2, d4):
        a = ((d2 & (C["r_alert"] | C["r_ub"])) == C["r_alert"] | C["r_ub"]) or \
            ((d4 & (C["l_alert"] | C["l_ub"])) == C["l_alert"] | C["l_ub"])
        s.alert, s.age = int(a), C["age"]

    def tx(s, d4):
        m = C["int_mask"]
        s.user = d4 & m
        idle = s.age == 0
        if not idle:
            s.age -= 1
            idle = not s.alert or not s.user
        if idle:
            s.phase = s.run = 0
            if s.hold:
                s.hold -= 1
            return d4
        if s.run > C["runmax"] - 1:
            return d4
        s.run += 1
        s.hold = C["hold"]
        if s.phase <= C["blip"] - 1:
            x = 0x20 if s.user <= 0x10 else s.user - 0x10
            d4 = (d4 & (0xFF ^ m)) | x
        s.phase = 0 if s.phase + 1 > C["period"] - 1 else s.phase + 1
        return d4

    def echo(s, d7):
        if s.hold and s.user:
            return (d7 & (0xFF ^ C["int_mask"])) | s.user
        return d7


class Emu:
    REGS = ("r0", "r3", "r4", "r5", "r6", "r7", "r1")

    def __init__(s, k):
        s.k = k
        s.base, s.ret = NB["cave" + k], NB["ret" + k]
        s.mbreg = "r10" if k == "1" else "r29"
        s.e = EmulatorHelper(program)
        s.e.setBreakpoint(A(s.ret))
        s.e.writeMemory(A(C["scratch"]), jb([0] * C["scratch_len"]))
        s.runs = 0

    def frame(s, cs, payload, ram=()):
        e = s.e
        e.writeMemory(A(cs), jb([0x0C, 0x08, 0, 0, 0, 0, 0, 0] + list(payload)))
        for a, v in ram:
            e.writeMemory(A(a), jb([v]))
        vals = {"r0": 0x11111111, "r3": 0x33333333, "r4": 0x44444444, "r5": 0x55555555,
                "r6": 0x66666666, "r7": 0x0C48, "r1": 0x4000C000}
        for r, v in vals.items():
            e.writeRegister(r, v)
        e.writeRegister(s.mbreg, cs)
        e.writeRegister(e.getPCRegister(), s.base)
        # EmulatorHelper drops the VLE context bit on a taken branch (probe:
        # zz_emu_probe.py, run() dies decoding the first instruction after the first
        # taken branch), so single-step and re-assert the VLE context every step.
        ok, n, pc = True, 0, s.base
        while pc != s.ret and n < 3000:
            e.setContextRegister(VLE)
            ok = e.step(TaskMonitor.DUMMY)
            n += 1
            pc = int(e.getExecutionAddress().getOffset())
            if not ok:
                break
            assert s.base <= pc < s.base + len(NB["c" + s.k]) or pc == s.ret, \
                "cave%s left its span: pc=0x%X" % (s.k, pc)
        s.steps = getattr(s, "steps", 0) + n
        assert ok and pc == s.ret, "cave%s did not return: pc=0x%X err=%s" % (s.k, pc, e.getLastError())
        for r, v in vals.items():
            got = int(str(e.readRegister(r)))
            assert got == v, "cave%s %s clobbered 0x%X" % (s.k, r, got)
        assert int(str(e.readRegister(s.mbreg))) == cs
        csw = bytes(int(x) & 0xFF for x in e.readMemory(A(cs), 2))
        assert csw == bytes([0x0C, 0x48]), "displaced CS store not replayed: %s" % csw.hex()
        s.runs += 1
        return bytes(int(x) & 0xFF for x in e.readMemory(A(cs + 8), 8))

    def scratch(s):
        return list(int(x) & 0xFF for x in s.e.readMemory(A(C["scratch"]), C["scratch_len"]))


def timeline(k, user_d4, steps):
    """steps: list of (n_0C8_frames, cap) where cap = None (no 0x361 TX) or (d2, d4)."""
    em, mo = Emu(k), Model()
    sent, mism, n = [], 0, 0
    for nfr, cap in steps:
        for i in range(nfr):
            if cap is not None and i % 6 == 0:            # 0x361 every ~120 ms, first frame of a step
                p = [0x94, 0, cap[0], 0x21, cap[1], 0, 0, 0x0D]
                got = em.frame(C["cap_cs"], p)
                mo.cap(cap[0], cap[1])
                mism += got != bytes(p)                  # capture must not edit 0x361
            p = [0xDD, 0x87, 0x3E, 0xF2, user_d4, 0x38, 0xC6, 0x00]
            got = em.frame(C["tx_cs"], p)
            want = bytes(p[:4] + [mo.tx(user_d4)] + p[5:])
            mism += got != want
            if n % 4 == 0:                               # 0x2A7 every ~80 ms
                q = [0x80, 0x20, 0xAA, 0xA2, 0xFC, 0xFF, 0xBF, 0xCF]   # echo says 0 (00 in 5:4)
                g2 = em.frame(C["echo_cs"], q)
                w2 = bytes(q[:7] + [mo.echo(q[7])])
                mism += g2 != w2
            sc = em.scratch()
            mism += sc != [mo.alert, mo.age, mo.user, mo.phase, mo.hold, mo.run]
            sent.append(got[4] & C["int_mask"])
            n += 1
    return sent, mism, em, mo


def runs_of(seq):
    out = []
    for v in seq:
        if out and out[-1][0] == v:
            out[-1][1] += 1
        else:
            out.append([v, 1])
    return out


try:
    tid = program.startTransaction("verify")
    try:
        for k in ("1", "2"):
            ol = place(NB["cave" + k], bytes(HB["c" + k]))
            nl = place(NB["cave" + k], bytes(NB["c" + k]))
            v3(k, ol, nl, len(HB["c" + k]), len(NB["c" + k]))
            n_cta = NB["labels" + k]["CTA"]
            check(n_cta == NB["cave" + k] + len(HB["c" + k]) - TAIL + 4, "V3a cave%s CTA label = HSW DONE + 4" % k)
            tl = place(NB["cave" + k], bytes(TB["c" + k]))
            t_cta = NB["cave" + k] + len(OB["c" + k]) - TAIL + 4
            v3b(k, tl, t_cta, nl, n_cta)
            for kk in ("1", "2"):       # leave the artifact bytes in place for V4
                place(NB["cave" + kk], app(NB["cave" + kk], len(NB["c" + kk])))

        R = (0x27, 0xE0)       # right alert + UBs, left UBs
        L = (0x25, 0xF0)       # left alert + UB
        NOAL = (0x25, 0xE0)
        R_NOUB = (0x23, 0x00)  # alert bit without its update bit (stale field)
        for k in ("1", "2"):
            print(" cave%s (%s)" % (k, "single-frame r10" if k == "1" else "walker r29"))
            s, m, em, mo = timeline(k, 0xEF, [(100, NOAL)])
            check(m == 0 and set(s) == {0x20}, "V4 idle: 100 frames, intensity untouched, model mismatches=%d" % m)
            for name, d4, x in (("Medium", 0xEF, 0x10), ("Low", 0xDF, 0x20), ("High", 0xFF, 0x20)):
                u = d4 & 0x30
                s, m, em, mo = timeline(k, d4, [(10, NOAL), (100, R), (60, NOAL), (110, None)])
                rr = runs_of(s)
                want = [[u, 10], [x, 5], [u, 70], [x, 5], [u, 20 + 60 + 110]]
                check(m == 0 and rr == want,
                      "V4 R alert 2 s, user %s: %s (blip value 0x%02X), mismatches=%d" % (name, rr, x, m))
            s, m, em, mo = timeline(k, 0xEF, [(30, L), (40, NOAL)])
            check(m == 0 and runs_of(s) == [[0x10, 5], [0x20, 65]], "V4 L alert: %s, mismatches=%d" % (runs_of(s), m))
            # echo hold: during and HOLD frames after, then released
            em2, mo2 = Emu(k), Model()
            for i in range(30):
                if i % 6 == 0:
                    em2.frame(C["cap_cs"], [0x94, 0, 0x27, 0x21, 0xE0, 0, 0, 0x0D])
                em2.frame(C["tx_cs"], [0xDD, 0x87, 0x3E, 0xF2, 0xEF, 0x38, 0xC6, 0])
            q = [0x80, 0x20, 0xAA, 0xA2, 0xFC, 0xFF, 0xBF, 0xCF]
            g_on = em2.frame(C["echo_cs"], q)[7]
            em2.frame(C["cap_cs"], [0x94, 0, 0x25, 0x21, 0xE0, 0, 0, 0x0D])
            for i in range(C["hold"] - 1):
                em2.frame(C["tx_cs"], [0xDD, 0x87, 0x3E, 0xF2, 0xEF, 0x38, 0xC6, 0])
            g_last = em2.frame(C["echo_cs"], q)[7]
            em2.frame(C["tx_cs"], [0xDD, 0x87, 0x3E, 0xF2, 0xEF, 0x38, 0xC6, 0])
            g_off = em2.frame(C["echo_cs"], q)[7]
            check(g_on == 0xEF and g_last == 0xEF and g_off == 0xCF,
                  "V4 0x2A7 echo hold: active %02X, hold-1 %02X, after HOLD %02X (OEM CF)" % (g_on, g_last, g_off))
            s, m, em, mo = timeline(k, 0xEF, [(100, R_NOUB)])
            check(m == 0 and set(s) == {0x20}, "V4 alert bit without update bit: ignored, mismatches=%d" % m)
            s, m, em, mo = timeline(k, 0xEF, [(6, R), (120, None)])
            rr = runs_of(s)
            check(m == 0 and em.scratch()[1] == 0 and em.scratch()[5] == 0,
                  "V4 0x361 stops after 1 frame: stale after AGE=%d frames, phase/run reset; %s, mismatches=%d"
                  % (C["age"], rr, m))
            s, m, em, mo = timeline(k, 0xCF, [(100, R)])
            check(m == 0 and set(s) == {0x00}, "V4 no valid user setting (bits 0): untouched, mismatches=%d" % m)
            s, m, em, mo = timeline(k, 0xEF, [(C["runmax"] + 100, R)])
            blips = sum(1 for v in runs_of(s) if v[0] == 0x10)
            last_blip = max(i for i, v in enumerate(s) if v == 0x10)
            check(m == 0 and last_blip < C["runmax"] and blips == -(-C["runmax"] // C["period"]),
                  "V4 RUNMAX cap: %d blips, last at frame %d (< %d), mismatches=%d"
                  % (blips, last_blip, C["runmax"], m))
            # owner rule: at most two vibrations (dips) per event, however long; next event re-arms
            s, m, em, mo = timeline(k, 0xEF, [(500, R), (10, NOAL), (500, L), (20, NOAL)])
            first = sum(1 for v in runs_of(s[:500]) if v[0] == 0x10)
            second = sum(1 for v in runs_of(s[500:]) if v[0] == 0x10)
            starts = [i for i in range(1, len(s)) if s[i] == 0x10 and s[i - 1] != 0x10] + ([0] if s[0] == 0x10 else [])
            check(m == 0 and first == 2 and second == 2 and sorted(starts) == [0, 75, 510, 585],
                  "V4 two per event: 10 s R alert -> %d dips, then 10 s L alert -> %d dips, dip starts %s, "
                  "mismatches=%d" % (first, second, sorted(starts), m))
            # HSW status + bscurrent on the 0x280 emit gate
            H = NB["hsw"]
            em4 = Emu(k)
            res = []
            for nib, bsc in ((0x02, (0x81, 0x23)), (0x00, (0x81, 0x23)), (0x0F, (0x3F, 0xFF)), (0x00, (0x00, 0x00)),
                             (0xF0, (0x80, 0x01))):
                ram = [(H["lin32_d2"], nib), (H["bsc_scratch"], bsc[0]), (H["bsc_scratch"] + 1, bsc[1])]
                got = em4.frame(H["bsc_dst_cs"], [0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66], ram=ram)
                want_d0 = bsc[0] | (H["stat_bit"] if nib & 0x0F else 0)
                res.append(got == bytes([want_d0, bsc[1], 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]))
            check(all(res), "V4 HSW: 0x280 d0 b6 = (LIN 0x32 d2 & 0x0F) != 0, bscurrent d0/d1 copied (%d/5 cases)" % sum(res))
            # controls
            em3 = Emu(k)
            p = [1, 2, 3, 4, 0xEF, 6, 7, 8]
            check(em3.frame(0xFFFC00B0, p) == bytes(p), "V4 control: ungated mailbox 0xFFFC00B0 untouched")
            got = em3.frame(0xFFFC0080, [0, 0x40, 0, 0, 0, 0, 0, 0],
                            ram=[(0x40000707, 0x00), (0x40000705, 0x00), (0x40011000, 0)])
            check(got[1] & 0x40 == 0 and got[5] & 0x80, "V4 control: acc-fix still maps RES+ -> Set+ on 0x030 (%s)" % got.hex())
            print("    emulated cave runs (last scenario + controls): %d, steps %d" % (em.runs + em3.runs, em.steps + em3.steps))
    finally:
        program.endTransaction(tid, False)
except Exception:
    traceback.print_exc()
    FAILS.append("exception")
project.close()
print("RESULT:", "ALL PASS" if not FAILS else "FAIL (%d): %s" % (len(FAILS), FAILS))
sys.stdout.flush()
sys.exit(1 if FAILS else 0)
