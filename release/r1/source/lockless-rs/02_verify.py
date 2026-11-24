#!/usr/bin/env python3
"""Verify the lockless-RS test VBF from the artifact on disk.

V1  VBF structure, every block CRC-16, file CRC-32, internal sum8
V2  diff vs base = exactly the 5 edits + sum8 + block CRC16s + header checksum
V3  Ghidra (VLE ctx) disassembly of the artifact's bytes 0xADF50..0xADF9E
    equals the expected listing; instruction boundaries unchanged vs OEM
V4  behavioural model of the arms 6/7/8/2/3 (transcribed from the OEM listing),
    stock vs patched, over the relevant press sequences
"""
import os
import re
import struct
import sys
import traceback
import zlib
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("b", os.path.join(HERE, "01_build_vbf.py"))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)

FAIL = []


def check(ok, msg):
    print("  [%s] %s" % ("PASS" if ok else "FAIL", msg))
    if not ok:
        FAIL.append(msg)


# ------------------------------------------------------------------ V1 / V2
def v1_v2():
    base, new = open(B.BASE, "rb").read(), open(B.OUT, "rb").read()
    ds, blocks = B.parse(bytearray(new))
    for b in blocks:
        stored = struct.unpack_from(">H", new, b["crcoff"])[0]
        calc = B.crc16(new[b["dataoff"]:b["dataoff"] + b["length"]])
        check(stored == calc, "block 0x%06X CRC16 %04X" % (b["start"], stored))
    m = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", new[:ds])
    check(int(m.group(1), 16) == zlib.crc32(new[ds:]) & 0xFFFFFFFF, "file CRC32 0x%s" % m.group(1).decode())
    s = struct.unpack_from(">H", new, B.fo(blocks, B.SUM8_AT))[0]
    check(s == B.sum8(bytearray(new), blocks), "internal sum8 0x%04X" % s)

    # V2: diff scope
    bds, bblocks = B.parse(bytearray(base))
    check(len(base) == len(new) and bds == ds and
          [(b["start"], b["length"]) for b in bblocks] == [(b["start"], b["length"]) for b in blocks],
          "layout byte-exact (same size, header end, block table)")
    allowed = set()
    for fa, oem, nb, _ in B.EDITS:
        o = B.fo(blocks, fa)
        allowed |= set(range(o, o + len(bytes.fromhex(nb))))
    o = B.fo(blocks, B.SUM8_AT)
    allowed |= {o, o + 1}
    for b in blocks:
        allowed |= {b["crcoff"], b["crcoff"] + 1}
    allowed |= set(range(m.start(1), m.end(1)))
    diff = [i for i in range(len(new)) if base[i] != new[i]]
    unexpected = [i for i in diff if i not in allowed]
    check(not unexpected, "diff = %d bytes, %d outside declared spans" % (len(diff), len(unexpected)))
    edit_bytes = sum(1 for fa, oem, nb, _ in B.EDITS
                     for k in range(len(bytes.fromhex(nb)))
                     if bytes.fromhex(oem)[k] != bytes.fromhex(nb)[k])
    code_diff = [i for i in diff if i in allowed and i < B.fo(blocks, B.SUM8_AT)
                 and any(B.fo(blocks, fa) <= i < B.fo(blocks, fa) + len(bytes.fromhex(nb))
                         for fa, _, nb, _ in B.EDITS)]
    check(len(code_diff) == edit_bytes, "code diff %d B == expected changed edit bytes %d" % (len(code_diff), edit_bytes))
    return new, blocks


# ------------------------------------------------------------------ V3
EXPECT = [
    (0xADF50, "e_lbz r0,-0x593c(r5)"), (0xADF54, "se_cmpi r0,0x0"),
    (0xADF56, "e_bne cr0,0x000ae096"), (0xADF5A, "e_addi r4,r7,0x80"),
    (0xADF5E, "se_lhz r0,0x2(r4)"), (0xADF60, "se_andi r0,0xf"),
    (0xADF62, "se_cmpi r0,0x8"), (0xADF64, "e_bne cr0,0x000ae096"),
    (0xADF92, "se_li r0,0x2"), (0xADF94, "e_rlwimi r6,r0,0xc,0x10,0x13"),
    (0xADF9C, "se_blr"),
]


def v3(new, blocks):
    os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
    import pyghidra
    pyghidra.start()
    import jpype
    from ghidra.base.project import GhidraProject
    from ghidra.app.util import PseudoDisassembler
    project = GhidraProject.openProject(os.path.join(B.ROOT, "ghidra_proj_fullflash"),
                                        "BCM_OwnerFlash", True)
    try:
        prog = project.openProgram("/", "cflash.bin", True)
        af = prog.getAddressFactory().getDefaultAddressSpace()
        lst = prog.getListing()
        lo, hi = 0xADF50, 0xADF9E
        blob = new[B.fo(blocks, lo):B.fo(blocks, hi)]
        oem_bounds, new_bounds, got = [], [], {}
        ins = lst.getInstructionAt(af.getAddress(lo))
        while ins and ins.getAddress().getOffset() < hi:
            oem_bounds.append(ins.getAddress().getOffset())
            ins = lst.getInstructionAfter(ins.getAddress())
        tid = prog.startTransaction("verify-roundtrip")
        try:
            from ghidra.program.model.address import AddressSet
            from ghidra.app.cmd.disassemble import DisassembleCommand
            from ghidra.program.model.lang import RegisterValue
            from java.math import BigInteger
            lst.clearCodeUnits(af.getAddress(lo), af.getAddress(hi - 1), False)
            ctxreg = prog.getLanguage().getContextBaseRegister()
            prog.getProgramContext().setRegisterValue(
                af.getAddress(lo), af.getAddress(hi - 1),
                RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16)))
            prog.getMemory().setBytes(af.getAddress(lo),
                                      jpype.JArray(jpype.JByte)([x - 256 if x > 127 else x for x in blob]))
            DisassembleCommand(af.getAddress(lo), AddressSet(af.getAddress(lo), af.getAddress(hi - 1)),
                               False).applyTo(prog)
            ins = lst.getInstructionAt(af.getAddress(lo))
            while ins and ins.getAddress().getOffset() < hi:
                a = ins.getAddress().getOffset()
                new_bounds.append(a)
                got[a] = str(ins)
                print("    %06X  %-10s %s" % (a, bytes(int(x) & 0xFF for x in ins.getBytes()).hex().upper(), ins))
                ins = lst.getInstructionAfter(ins.getAddress())
        finally:
            prog.endTransaction(tid, False)      # rollback; project opened read-only anyway
        check(new_bounds == oem_bounds and len(oem_bounds) > 20,
              "instruction boundaries identical to OEM (%d instrs)" % len(oem_bounds))
        for a, t in EXPECT:
            check(got.get(a, "").lower() == t.lower(), "0x%06X decodes '%s' (got '%s')" % (a, t, got.get(a)))
    finally:
        project.close()


# ------------------------------------------------------------------ V4 model
# Arms transcribed from the OEM listing (APP_rs_seq_machine 0xADE12).  Frame =
# (enum, bit4).  valid/+6 strobes are per arriving frame (vehicle_session_rs_seq
# §5); one fob throughout so fob-match always holds.  Timers omitted: we only
# check which transitions a frame sequence produces.
def step(st, fr, patched, session):
    enum, bit4 = fr
    if st == 6:
        if patched:
            if session:                  # 0xADF50..56: latch != 0 -> return
                return 6, None
            return (2, None) if enum == 8 else (6, None)
        return (7, None) if enum == 1 else (6, None)   # stock: cfg 0x8116=2 passes
    if st == 7:
        if bit4 == 0:
            return 8, None
        if enum == 1:
            return 7, None
        return 6, "cancel"
    if st == 8:
        if enum == 8:
            return 2, None
        if enum == 1:
            return 7, None
        return (6, "cancel") if bit4 else (8, None)
    if st == 2:
        if bit4 == 0:
            return 3, None
        if enum == 8:
            return 2, None
        return 6, "cancel"
    if st == 3:
        if enum == 8 and bit4:
            return 4, "VERDICT"
        if enum == 8:
            return 3, None
        return (6, "cancel") if bit4 else (3, None)
    return st, None


def run(frames, patched, session=False):
    st, trace = 6, []
    for fr in frames:
        st, ev = step(st, fr, patched, session)
        trace.append(st)
        if ev == "VERDICT":
            return True, trace
    return False, trace


LOCK = [(1, 0), (1, 1), (1, 1), (0, 0)]
RS1 = [(8, 0), (8, 1), (8, 1), (0, 0)]
RS2 = [(8, 1), (8, 1), (0, 0)]


def v4():
    stock_ok, stock_tr = run(LOCK + RS1 + RS2, False)
    check(stock_ok, "model reproduces stock: LOCK + RS + RS -> verdict %s" % stock_tr)
    ok, tr = run(RS1 + RS2, True)
    check(ok, "patched: RS + RS (no LOCK) -> verdict %s" % tr)
    s_after_lock = run(LOCK, False)[1][-1]
    p_after_rs1 = run([(8, 0)], True)[1][-1]
    s_after_rs1 = run(LOCK + [(8, 0)], False)[1][-1]
    check(p_after_rs1 == s_after_rs1 == 2,
          "patched state after 1st RS frame (%d) == stock after LOCK+1st RS frame (%d)" % (p_after_rs1, s_after_rs1))
    s_tail = run(LOCK + RS1 + RS2, False)[1][len(LOCK) + 1:]
    p_tail = run(RS1 + RS2, True)[1][1:]
    check(s_tail == p_tail, "RS presses follow the identical stock path afterwards %s" % p_tail)
    check(not run(RS1 + RS2, False)[0], "control: stock RS + RS without LOCK -> no verdict")
    check(not run(RS1 + RS2, True, session=True)[0], "patched: RS during active session -> no arm (stock stop)")
    check(not run(LOCK + LOCK, True)[0] and run(LOCK, True)[1] == [6] * len(LOCK),
          "patched: LOCK presses no longer touch the RS machine")
    ok, tr = run(LOCK + RS1 + RS2, True)
    check(ok, "patched: LOCK + RS + RS (old habit) still starts %s" % tr)
    print("  NOTE stop-press hazard (session latch clearing mid-press) is NOT modelled: needs vehicle peek")


def main():
    print("V1/V2 integrity + diff scope")
    new, blocks = v1_v2()
    print("V3 disassembly of artifact bytes")
    v3(new, blocks)
    print("V4 behavioural model")
    v4()
    print("\nRESULT: %s" % ("ALL PASS" if not FAIL else "%d FAIL" % len(FAIL)))
    return 1 if FAIL else 0


try:
    rc = main()
except Exception:
    traceback.print_exc()
    rc = 2
sys.stdout.flush()
sys.stderr.flush()
os._exit(rc)
