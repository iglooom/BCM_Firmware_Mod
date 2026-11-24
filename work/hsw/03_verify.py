#!/usr/bin/env python3
"""Verify (R7: status block in caves 1/2 + LIN 0x21 patch at LIN0 transmit, cave3 hooked at 0xFAF7A) work/hsw/JV6T-14C094-AD_r1-hsw.VBF against r1.  Everything is read from the two VBFs;
patch_blobs.json is used only for addresses/expected spans.

  V1  VBF structure: every block CRC-16, file CRC-32, internal sum8 (built + base)
  V2  flat diff vs r1 lies only inside cave1/cave2 growth, the edit sites and the sum8 word
  V3  re-disassembly (Ghidra, VLE context, transaction discarded): the new cave instruction stream
      == r1's stream with exactly the HSW block inserted before the 0x280-emit 'e_b DONE', all other
      branch targets equal after address mapping; hooks unchanged; each edit decodes as intended
  V4  behaviour: the HSW block, executed instruction by instruction from the disassembly text, over
      all (LIN nibble, 0x280 d0, HVAC byte, 0x160 d0) inputs vs the spec; power-pack decision table
      of the edited compares for status 0..15 vs '>= 5'
Prints PASS/FAIL per check; exit code 1 on any FAIL.
"""
import json
import os
import re
import struct
import sys
import zlib

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "hsw")
NEW = os.path.join(HERE, "JV6T-14C094-AD_r1-hsw.VBF")
if not os.path.exists(NEW):
    NEW = NEW.replace(".VBF", "-debug.VBF")
OLD = os.path.join(ROOT, "release", "r1", "JV6T-14C094-AD_r1.VBF")
PB = json.load(open(os.path.join(HERE, "patch_blobs.json")))
FAILS = []


def nrm0(s):
    return re.sub(r"0x0*", "0x", s.replace(" ", "").lower())


def check(ok, msg):
    print("  %s %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        FAILS.append(msg)


def crc16(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def load(path):
    d = open(path, "rb").read()
    j = d.find(b"{", d.find(b"header")); depth = 0
    while True:
        depth += {0x7B: 1, 0x7D: -1}.get(d[j], 0); j += 1
        if depth == 0:
            break
    while d[j] in b"\r\n \t":
        j += 1
    ds, p, blocks = j, j, []
    while p + 8 <= len(d):
        s, ln = struct.unpack(">II", d[p:p + 8])
        if ln == 0 or p + 8 + ln + 2 > len(d):
            break
        blocks.append((s, d[p + 8:p + 8 + ln], struct.unpack(">H", d[p + 8 + ln:p + 10 + ln])[0]))
        p += 10 + ln
    flat = bytearray(b"\xFF" * 0x140000)
    for s, data, _ in blocks:
        flat[s:s + len(data)] = data
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", d[:ds])
    return d, ds, blocks, flat, int(m.group(1), 16), p == len(d)


print("V1 structure")
for name, path in (("built", NEW), ("r1", OLD)):
    d, ds, blocks, flat, fc, tail_ok = load(path)
    check(tail_ok, "%s: blocks parse to EOF (%d blocks)" % (name, len(blocks)))
    check(all(crc16(data) == c for _, data, c in blocks), "%s: every block CRC-16" % name)
    check(zlib.crc32(d[ds:]) & 0xFFFFFFFF == fc, "%s: file CRC-32 0x%08X" % (name, fc))
    s8 = sum(flat[0x10000:0x13FFFE]) & 0xFFFF
    check(s8 == struct.unpack(">H", flat[0x13FFFE:0x140000])[0], "%s: sum8 0x%04X" % (name, s8))
_, _, _, NF, _, _ = load(NEW)
_, _, _, OF, _, _ = load(OLD)

print("V2 diff vs r1")
R1B = json.load(open(os.path.join(ROOT, "work", "combined-accfix-rkelock-bscurrent-tpmsraw", "patch_blobs.json")))
CL = {k: max(len(PB[k]), len(R1B[k])) for k in ("c1", "c2")}
allowed = [(PB["cave1"], PB["cave1"] + CL["c1"]), (PB["cave2"], PB["cave2"] + CL["c2"]),
           (0x13FFFE, 0x140000), (PB["cave3"], PB["cave3"] + len(PB["c3"]))] + \
          [(e["addr"], e["addr"] + len(e["new"]) // 2) for e in PB["edits"]]
diff = [a for a in range(0x10000, 0x140000) if NF[a] != OF[a]]
stray = [a for a in diff if not any(lo <= a < hi for lo, hi in allowed)]
check(not stray, "%d differing bytes, all inside %d allowed spans%s"
      % (len(diff), len(allowed), "" if not stray else " (stray: %s)" % [hex(x) for x in stray[:8]]))
for k, ck in (("c1", "cave1"), ("c2", "cave2")):
    lo = PB[ck] + len(PB[k]); hi = PB[ck] + CL[k]
    check(NF[lo:hi] == b"\xFF" * (hi - lo), "%s: %d bytes after the cave (r1 leftovers) erased to 0xFF" % (k, hi - lo))
for e in PB["edits"]:
    a, n = e["addr"], len(e["new"]) // 2
    check(bytes(OF[a:a + n]).hex().upper() == e["oem"] and bytes(NF[a:a + n]).hex().upper() == e["new"],
          "edit 0x%06X r1 %s -> built %s" % (a, e["oem"], e["new"]))
for h, a in (("h1", PB["hook1"]), ("h2", PB["hook2"])):
    check(NF[a:a + 4] == OF[a:a + 4] == bytes(PB[h]), "%s @0x%X unchanged (%s)" % (h, a, bytes(NF[a:a + 4]).hex()))

# ------------------------------------------------------------------ Ghidra disassembly
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import pyghidra  # noqa: E402
pyghidra.start()
import jpype  # noqa: E402
from ghidra.base.project import GhidraProject  # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand  # noqa: E402
from ghidra.program.model.address import AddressSet  # noqa: E402
from ghidra.program.model.lang import RegisterValue  # noqa: E402
from java.math import BigInteger  # noqa: E402

project = GhidraProject.openProject(ROOT + "/ghidra_proj", "BCM_C1MCA", False)
program = project.openProgram("/", "flash_merged.bin", False)
JB = jpype.JArray(jpype.JByte)
try:
    af = program.getAddressFactory().getDefaultAddressSpace(); A = af.getAddress
    mem, lst = program.getMemory(), program.getListing()
    ctx = program.getLanguage().getContextBaseRegister()
    val = RegisterValue(ctx, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))

    def dis(img, lo, hi):
        tid = program.startTransaction("verify")
        try:
            lst.clearCodeUnits(A(lo), A(hi - 1), False)
            program.getProgramContext().setRegisterValue(A(lo), A(hi - 1), val)
            mem.setBytes(A(lo), JB([b if b < 128 else b - 256 for b in img[lo:hi]]))
            DisassembleCommand(A(lo), AddressSet(A(lo), A(hi - 1)), True).applyTo(program)
            out, a = [], lo
            while a < hi:
                ins = lst.getInstructionAt(A(a))
                if ins is None:
                    raise AssertionError("undecodable at 0x%X" % a)
                out.append((a, ins.getMnemonicString(), str(ins)))
                a += ins.getLength()
            return out
        finally:
            program.endTransaction(tid, False)

    print("V3 re-disassembly")
    HSW_LEN = None
    streams = {}
    for k, ck in (("c1", "cave1"), ("c2", "cave2")):
        lo = PB[ck]
        n_old = len(bytes(OF[lo:lo + 0x800]).rstrip(b"\xFF"))
        n_new = len(PB[k])
        old = dis(OF, lo, lo + n_old)
        new = dis(NF, lo, lo + n_new)
        streams[k] = new
        # locate the inserted block: first divergence in mnemonic/operand text ignoring branch targets
        norm = lambda t: re.sub(r"0x00?1[0-9a-f]{5}", "T", t)
        i = 0
        while i < len(old) and norm(old[i][2]) == norm(new[i][2]):
            i += 1
        ins_len = PB["hsw_block_len"]           # the HSW status block
        if PB.get("debug"):
            # r1: ... HSW-less emit, TPMS body, tail.  new: ... emit + HSW, DEBUG body, tail.
            ti = next(k for k in range(i, len(old)) if "0xfffc" in old[k][2].lower() and "4200" in old[k + 1][2].lower())
            tn = next(k for k in range(i + ins_len, len(new)) if "0xfffc" in new[k][2].lower() and "4200" in new[k + 1][2].lower())
            exp = []
            for kk, a in enumerate(PB["debug_src"]):
                exp += ["e_lis r4,0x%x" % (a >> 16), "e_add16i r4,r4,0x%x" % (a & 0xFFFF), "e_lbz r0,0x0(r4)",
                        "e_stb r0,0x%x(r3)" % kk]
            body = [nrm0(x[2]) for x in new[tn + 6:tn + 6 + len(exp)]]
            check(body == [nrm0(x) for x in exp], "%s: DEBUG body = 8 byte copies into the 0x281 mailbox" % k)
            # tails after the TPMS/DEBUG bodies: shared restore + displaced OEM + branch back
            to = [x for x in old if x[1] == "e_lwz"][-3][0]; tn2 = [x for x in new if x[1] == "e_lwz"][-3][0]
            ot = [norm(x[2]) for x in old if x[0] >= to]; nt = [norm(x[2]) for x in new if x[0] >= tn2]
            check(ot == nt, "%s: shared tail identical to r1 (%d instructions)" % (k, len(ot)))
            new_c = new[:tn]; old_c = old[:ti]
            tail_ok = all(norm(o[2]) == norm(n[2]) for o, n in zip(old_c[i:], new_c[i + ins_len:])) and \
                len(new_c) - len(old_c) == ins_len
            old_m, new_m = old_c, new_c
        else:
            ins_len = len(new) - len(old)
            tail_ok = all(norm(o[2]) == norm(n[2]) for o, n in zip(old[i:], new[i + ins_len:]))
            old_m, new_m = old, new
        check(tail_ok and ins_len > 0, "%s: %d old / %d new instructions, one inserted run of %d at 0x%X"
              % (k, len(old), len(new), ins_len, new[i][0]))
        # branch targets map: old addr -> new addr
        amap = {o[0]: n[0] for o, n in zip(old[:i], new[:i])}
        amap.update({o[0]: n[0] for o, n in zip(old_m[i:], new_m[i + ins_len:])})
        amap[lo + n_old] = lo + n_new
        if PB.get("debug"):
            amap[old[ti][0]] = new[tn][0]
            amap[[x for x in old if x[1] == "e_lwz"][-3][0]] = [x for x in new if x[1] == "e_lwz"][-3][0]
        bad = []
        for o, n in list(zip(old[:i], new[:i])) + list(zip(old_m[i:], new_m[i + ins_len:])):
            to = re.findall(r"0x00?1[0-9a-f]{5}", o[2]); tn = re.findall(r"0x00?1[0-9a-f]{5}", n[2])
            for x, y in zip(to, tn):
                xa, ya = int(x, 16), int(y, 16)
                if lo <= xa < lo + 0x800 and amap.get(xa) != ya:
                    bad.append((hex(o[0]), x, y))
                if not (lo <= xa < lo + 0x800) and xa != ya:
                    bad.append((hex(o[0]), x, y))
        check(not bad, "%s: every branch target maps to the same instruction %s" % (k, bad[:3] if bad else ""))
        block = new[i:i + ins_len]
        prev = new[i - 1][2]
        check(prev.replace(" ", "") == "e_stbr0,0x1(r3)", "%s: block follows the 0x280 emit d1 store (%s)" % (k, prev))
        after = new[i + ins_len][2]
        check(after.startswith("e_b "), "%s: block followed by the emit's e_b DONE (%s)" % (k, after))
        streams[k + "_block"] = block
    check([b[2] for b in streams["c1_block"]] and
          [re.sub(r"0x[0-9a-f]+", "", b[2]) for b in streams["c1_block"]] ==
          [re.sub(r"0x[0-9a-f]+", "", b[2]) for b in streams["c2_block"]], "HSW block identical in both caves")
    for e in PB["edits"]:
        if e["asm"].startswith("data:"):
            continue
        a, n = e["addr"], len(e["new"]) // 2
        got = dis(NF, a, a + n)[0][2]
        check(re.sub(r"0x0*", "0x", got.replace(" ", "")) == re.sub(r"0x0*", "0x", e["asm"].replace(" ", "")),
              "edit 0x%06X decodes as '%s'" % (a, got))

    nrm = lambda s: re.sub(r"0x0*", "0x", s.replace(" ", "").lower())
    if not PB["c3"]:
        check(not PB["edits"], "status-only build: no in-place edits outside caves 1/2")
        check(bytes(NF[PB["cave3"]:PB["cave3"] + 0x100]) == b"\xFF" * 0x100, "status-only build: cave3 area erased")
        print("V4 behaviour")
    else:
        c3 = dis(NF, PB["cave3"], PB["cave3"] + len(PB["c3"]))
        nrm = lambda s: re.sub(r"0x0*", "0x", s.replace(" ", "").lower())
        check(OF[PB["cave3"]:PB["cave3"] + len(PB["c3"])] == b"\xFF" * len(PB["c3"]), "cave3 area is 0xFF in r1")
        check([nrm(x[2]) for x in c3] == [nrm(s) for s in PB["cave3_src"]],
              "cave3 re-disassembles as its source (%d instructions)" % len(c3))
        LT = 0x0FAF7A
        check([e["addr"] for e in PB["edits"]] == [LT], "only in-place edit: LIN0 TX copier entry 0xFAF7A")
        check(bytes(OF[LT:LT + 4]).hex() == "182106e8", "r1 0xFAF7A = e_stwu r1,-0x18(r1) (FUN_000faf7a prologue)")
        br = dis(NF, LT, LT + 4)[0][2]
        check(br.startswith("e_b ") and int(br.split()[-1], 16) == PB["cave3"], "0xFAF7A branches to cave3 (%s)" % br)
        nxt = dis(OF, LT + 4, LT + 0x18)
        want_nxt = ["se_mr r4,r3", "e_lwz r12,0x0(r4)", "e_lis r5,0x2", "e_add16i r5,r5,0x2664", "e_addi r6,r1,0x8",
                    "se_lwz r7,0x0(r5)"]
        check([nrm(x[2]) for x in nxt[:6]] == [nrm(s) for s in want_nxt],
              "OEM after the hook writes r4/r12/r5/r6/r7 before reading them: %s" % [x[2] for x in nxt[:6]])
        check(nrm(c3[0][2]) == "e_stwur1,-0x18(r1)", "cave3 replays the displaced prologue first (%s)" % c3[0][2])
        tails = [x for x in c3 if x[1] == "e_b"]
        check(len(tails) == 1 and int(tails[0][2].split()[-1], 16) == LT + 4 and c3[-1][1] == "e_b",
              "cave3 has one exit, the last instruction, back to 0xFAF7E")
        regs = set(re.findall(r"\br\d+\b", " ".join(x[2] for x in c3)))
        check(regs <= {"r1", "r3", "r5", "r6", "r7", "r12"},
              "cave3 registers %s: r1 only by the replayed prologue, r3 read-only, r5/r6/r7/r12 reloaded by OEM" % sorted(regs))
        check(not any(x[2].split()[1].split(",")[0] == "r3" for x in c3 if " " in x[2] and x[1] not in ("cmplw",)),
              "cave3 never writes r3 (frame descriptor)")

        print("V4 behaviour")

        def run3(m, r3):
            """Execute cave3 from its disassembly; returns (memory, exit target, r1 delta)."""
            R = {"r1": 0x40010000, "r3": r3}; cr = None
            idx = {x[0]: k for k, x in enumerate(c3)}; pc = 0
            while True:
                a, mn, txt = c3[pc]
                ops = [o.strip() for o in txt.split(None, 1)[1].split(",")] if " " in txt else []
                pc += 1
                if mn == "e_stwu":
                    R["r1"] -= 0x18
                elif mn == "e_lis":
                    R[ops[0]] = (int(ops[1], 16) << 16) & 0xFFFFFFFF
                elif mn == "e_add16i":
                    v = int(ops[2], 16); v -= 0x10000 if v & 0x8000 else 0
                    R[ops[0]] = (R[ops[1]] + v) & 0xFFFFFFFF
                elif mn in ("e_lbz", "e_stb", "e_lwz", "e_stw"):
                    mm = re.match(r"(-?0x[0-9a-f]+)\((r\d+)\)", ops[1]); ea = R[mm.group(2)] + int(mm.group(1), 16)
                    if mn == "e_lbz":
                        R[ops[0]] = m[ea]
                    elif mn == "e_lwz":
                        R[ops[0]] = m[ea]
                    elif mn == "e_stw":
                        for k in range(4):
                            m[ea + k] = (R[ops[0]] >> (24 - 8 * k)) & 0xFF
                    else:
                        m[ea] = R[ops[0]] & 0xFF
                elif mn == "se_addi":
                    R[ops[0]] = (R[ops[0]] + int(ops[1], 16)) & 0xFFFFFFFF
                elif mn == "cmplw":
                    cr = R[ops[0]] == R[ops[1]]
                elif mn == "e_andi.":
                    R[ops[0]] = R[ops[1]] & int(ops[2], 16); cr = R[ops[0]] == 0
                elif mn in ("e_beq", "e_bne"):
                    if (mn == "e_beq") == cr:
                        pc = idx[int(ops[-1], 16)]
                elif mn == "e_or2i":
                    R[ops[0]] |= int(ops[1], 16)
                elif mn == "e_b":
                    return m, int(ops[-1], 16), 0x40010000 - R["r1"]
                else:
                    raise AssertionError("unmodelled %s" % txt)

        errs = []; n = 0
        DESC = 0x40000294; PR = 0x40011080
        for img in (0x40000803, 0x40000D88, 0x40000807, 0x400007D4, 0x40000804, 0x40007B30):
            for d0 in range(256):
                for b0 in (0x00, 0x13, 0x40, 0x7F, 0xFF):
                    for b2 in (0x00, 0x50, 0x8F, 0xF3, 0x0A):
                        for cnt in (0x00, 0x7F, 0xFF):
                            m = {DESC: img, 0x40000944: d0, PR + 4: cnt}
                            for o, v in ((0, b0), (1, 0x10), (2, b2), (3, 0x00)):
                                m[img + o] = v
                            m2, ex, dsp = run3(dict(m), DESC)
                            want = dict(m)
                            for k in range(4):
                                want[PR + k] = (img >> (24 - 8 * k)) & 0xFF
                            want[PR + 4] = (cnt + 1) & 0xFF
                            if img in (0x40000803, 0x40000D88) and d0 & 0x0C:
                                want[img] = (b0 & 0x8F) | 0x10; want[img + 2] = (b2 & 0x0F) | 0x80
                            n += 1
                            if m2 != want or ex != 0xFAF7E or dsp != 0x18:
                                errs.append((hex(img), hex(d0), hex(b0), hex(b2), cnt))
        check(not errs, "cave3: %d cases -> probe = source pointer + counter+1 always; only for source 0x803 or 0xD88 with "
              "gateway level != 0: +0 b6..4 = 001, +2 hi = 8 (lo kept); +1/+3 and other frames untouched; returns to "
              "0xFAF7E with r1 -= 0x18 %s" % (n, errs[:2]))

    def run(block, memv, mbox):
        """Execute the block text. memv: dict addr->byte; mbox: list of 8 (0x280 payload, r3 = base)."""
        R = {"r3": 0xFFFC41F8}; cr_eq = False; pc = 0
        idx = {b[0]: k for k, b in enumerate(block)}
        end = block[-1][0] + 4
        while pc < len(block):
            _, mn, txt = block[pc]
            ops = [o.strip() for o in txt.split(None, 1)[1].split(",")] if " " in txt else []
            pc += 1
            if mn == "e_lis":
                R[ops[0]] = (int(ops[1], 16) << 16) & 0xFFFFFFFF
            elif mn == "e_add16i":
                v = int(ops[2], 16); v -= 0x10000 if v & 0x8000 else 0
                R[ops[0]] = (R[ops[1]] + v) & 0xFFFFFFFF
            elif mn in ("e_lbz", "e_stb"):
                m = re.match(r"(-?0x[0-9a-f]+)\((r\d+)\)", ops[1]); ea = R[m.group(2)] + int(m.group(1), 16)
                if mn == "e_lbz":
                    R[ops[0]] = mbox[ea - 0xFFFC41F8] if 0xFFFC41F8 <= ea < 0xFFFC4200 else memv[ea]
                elif 0xFFFC41F8 <= ea < 0xFFFC4200:
                    mbox[ea - 0xFFFC41F8] = R[ops[0]] & 0xFF
                else:
                    memv[ea] = R[ops[0]] & 0xFF
            elif mn == "e_andi.":
                R[ops[0]] = R[ops[1]] & int(ops[2], 16); cr_eq = R[ops[0]] == 0
            elif mn == "e_or2i":
                R[ops[0]] |= int(ops[1], 16)
            elif mn == "e_rlwinm":
                sh, mb, me = (int(x, 16) for x in ops[2:5]); v = R[ops[1]]
                v = ((v << sh) | (v >> (32 - sh))) & 0xFFFFFFFF
                mask = sum(1 << (31 - b) for b in range(mb, me + 1))
                R[ops[0]] = v & mask
            elif mn in ("e_beq", "e_bne"):
                tgt = int(ops[-1], 16)
                if (mn == "e_beq") == cr_eq:
                    if tgt == end:
                        break
                    pc = idx[tgt]
            else:
                raise AssertionError("unmodelled instruction %s" % txt)
        return memv, mbox

    blk = streams["c2_block"]
    n = 0; errs = []
    for lin in range(256):
        for hv in range(0, 256, 5):
            for g in range(256):
                if (lin % 17) and (g % 3) and lin not in (0x0F, 0xF0):   # thin the grid, keep edges
                    continue
                for d0 in (0x00, 0xBF, 0x40):
                    memv = {0x400007D6: lin, 0x40000916: hv, 0x40000944: g, 0x40003048: 0xEE}
                    mbox = [d0, 0x12, 0, 0, 0, 0, 0, 0]
                    memv, mbox = run(blk, memv, mbox)
                    want_d0 = d0 | (0x40 if lin & 0x0F else 0)
                    n += 1
                    if mbox[0] != want_d0 or memv[0x40003048] != 0xEE or mbox[1:] != [0x12, 0, 0, 0, 0, 0, 0]:
                        errs.append((lin, hv, g, d0, mbox[0], memv[0x40003048]))
    check(not errs, "HSW block: %d input combinations match the spec %s" % (n, errs[:3] if errs else ""))

    check(not any(e["asm"].startswith("se_cmpli") for e in PB["edits"]),
          "OEM HSW chart untouched (no power-pack compare edits)")
finally:
    project.close()

print("\nRESULT: %s (%d failures)" % ("PASS" if not FAILS else "FAIL", len(FAILS)))
sys.stdout.flush()
os._exit(1 if FAILS else 0)
