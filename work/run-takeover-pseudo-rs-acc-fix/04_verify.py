#!/usr/bin/env python3
"""Verify combined ACC-FIX + pseudo-RS retained-run VBF."""
import hashlib
import importlib.util
import json
import os
import re
import struct
import sys
import traceback
import unittest
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HERE = os.path.dirname(__file__)
VBF = os.path.join(HERE, "JV6T-14C094-AD_pseudo-rs-plus-acc-fix.VBF")
SRC = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
BLOBS = os.path.join(HERE, "hold_blobs.json")
INFO = os.path.join(HERE, "build_info.json")
SUM8_AT = 0x13FFFE
APP_BASE = 0x10020
TARGET = "JV6T-14C094-AD"
OEM_SHA256 = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"
CAVE_LIMITS = {
    "cave2": (0x117400, 0x118000),
    "pwpck": (0x11A000, 0x11A100),
    "shutdown1": (0x11A400, 0x11A600),
    "rs_doubleclick": (0x11B000, 0x11B100),
    "scl_view1": (0x117B00, 0x117B80),
    "scl_view2": (0x117B80, 0x117C00),
    "scl_view3": (0x117C00, 0x117C80),
    "latch": (0x11D000, 0x11D100),
    "pcm": (0x11D100, 0x11D200),
    "controller": (0x11D200, 0x11D400),
    "rfa_rx": (0x11D400, 0x11D900),
    "pd13": (0x11D900, 0x11DA00),
}
EXPECTED_HOOKS = {0xFC440, 0xFC2C2, 0x49842, 0xADF5E,
                  0x452A8, 0x42F54, 0x40518, 0x48C6E, 0x50736,
                  0xB3262, 0xB34AA, 0xB363C}
passes = failures = 0


def check(name, condition, detail=""):
    global passes, failures
    print("  %-62s %s%s" % (name, "PASS" if condition else "FAIL",
                             ("  " + detail) if detail else ""))
    if condition: passes += 1
    else: failures += 1


def crc16(data):
    value = 0xFFFF
    for byte in data:
        value ^= byte << 8
        for _ in range(8):
            value = (((value << 1) ^ 0x1021) & 0xFFFF
                     if value & 0x8000 else (value << 1) & 0xFFFF)
    return value


def header_end(data):
    pos = data.find(b"{", data.find(b"header")); depth = 0
    while pos < len(data):
        if data[pos] == 0x7B: depth += 1
        elif data[pos] == 0x7D:
            depth -= 1
            if depth == 0: return pos + 1
        pos += 1
    raise AssertionError("bad VBF header")


def parse(path):
    data = bytearray(open(path, "rb").read()); offset = header_end(data)
    while data[offset] in (0x0D, 0x0A, 0x20, 0x09): offset += 1
    data_start = offset; blocks = []
    while offset + 8 <= len(data):
        start, length = struct.unpack(">II", data[offset:offset + 8])
        if not length or offset + 8 + length + 2 > len(data): break
        blocks.append({"start": start, "length": length, "dataoff": offset + 8,
                       "crcoff": offset + 8 + length})
        offset += 8 + length + 2
    check("VBF parser consumed complete file", offset == len(data))
    return data, data_start, blocks


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def text_has_address(text, address):
    compact = text.lower().replace("0x", "").lstrip("0")
    return ("%x" % address) in compact


def main():
    manifest = json.load(open(BLOBS)); info = json.load(open(INFO))
    print("=" * 88)
    print("ACC-FIX + PSEUDO-RS RETAINED-RUN VERIFY")
    print("=" * 88)
    data, data_start, blocks = parse(VBF)
    source, source_start, source_blocks = parse(SRC)
    output_sha = hashlib.sha256(bytes(data)).hexdigest()
    source_sha = hashlib.sha256(bytes(source)).hexdigest()

    check("manifest target pinned", manifest.get("target") == TARGET)
    check("manifest kind pinned",
          manifest.get("kind") ==
          "acc-fix-plus-lock-ignoff-native-lock-pseudo-rs-retained-run")
    check("build_info target pinned", info.get("target") == TARGET)
    check("OEM source SHA-256 pinned", source_sha == OEM_SHA256, source_sha)
    check("artifact SHA-256 matches build_info", output_sha == info.get("sha256"), output_sha)
    check("source SHA-256 matches build_info", source_sha == info.get("source_sha256"))
    check("block layout byte-exact",
          [(b["start"], b["length"]) for b in blocks] ==
          [(b["start"], b["length"]) for b in source_blocks])

    spans = []
    check("manifest contains exactly intended twelve caves",
          set(manifest["blobs"]) == set(CAVE_LIMITS), repr(sorted(manifest["blobs"])))
    hooks = {item.get("hook_addr") for item in manifest["blobs"].values()}
    check("manifest contains exactly intended hooks", hooks == EXPECTED_HOOKS, repr(sorted(hooks)))
    check("only direct edit is accepted-state 7->2",
          len(manifest.get("direct_edits", [])) == 1 and
          manifest["direct_edits"][0].get("name") == "rs_state6_to_state2" and
          manifest["direct_edits"][0].get("address") == 0xADF92 and
          bytes(manifest["direct_edits"][0].get("expected", [])) == bytes.fromhex("4870"))
    for name, (expected, limit) in CAVE_LIMITS.items():
        item = manifest["blobs"].get(name, {})
        start = item.get("cave_addr", -1); end = start + len(item.get("cave", []))
        check(name + " cave address/limit pinned",
              start == expected and expected < end <= limit,
              "0x%X..0x%X <= 0x%X" % (start, end, limit))
        spans.append((start, end, name))
    spans.sort()
    overlap = [(a[2], b[2]) for a, b in zip(spans, spans[1:]) if a[1] > b[0]]
    check("cave spans do not overlap", not overlap, repr(overlap))

    for block in blocks:
        calc = crc16(bytes(data[block["dataoff"]:block["dataoff"] + block["length"]]))
        stored = struct.unpack_from(">H", data, block["crcoff"])[0]
        check("CRC-16 block 0x%X" % block["start"], calc == stored, "0x%04X" % stored)
    match = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(data[:data_start]))
    calc32 = zlib.crc32(bytes(data[data_start:])) & 0xFFFFFFFF
    check("file CRC-32", match is not None and int(match.group(1), 16) == calc32,
          "0x%08X" % calc32)

    app = next(b for b in blocks if b["start"] == APP_BASE)
    source_app = next(b for b in source_blocks if b["start"] == APP_BASE)
    rchw = next(b for b in blocks if b["start"] == 0x10000)
    def app_bytes(address, length):
        off = app["dataoff"] + address - APP_BASE
        return bytes(data[off:off + length])
    flat = bytearray(b"\xFF" * (0x140000 - 0x10000))
    flat[:rchw["length"]] = data[rchw["dataoff"]:rchw["dataoff"] + rchw["length"]]
    flat[0x20:0x20 + app["length"]] = data[app["dataoff"]:app["dataoff"] + app["length"]]
    stored_sum = struct.unpack(">H", app_bytes(SUM8_AT, 2))[0]
    calc_sum = sum(flat[:SUM8_AT - 0x10000]) & 0xFFFF
    check("internal sum8", stored_sum == calc_sum, "0x%04X" % stored_sum)
    check("internal checksum high half remains OEM", app_bytes(SUM8_AT - 2, 2) == b"\xFF\xFF")

    allowed = set(range(SUM8_AT, SUM8_AT + 2))
    for name, item in manifest["blobs"].items():
        cave = bytes(item["cave"]); ca = item["cave_addr"]
        check(name + " cave bytes from rebuilt VBF", app_bytes(ca, len(cave)) == cave)
        allowed.update(range(ca, ca + len(cave)))
        hook = bytes(item["hook"]); ha = item["hook_addr"]
        check(name + " hook bytes from rebuilt VBF", app_bytes(ha, len(hook)) == hook)
        allowed.update(range(ha, ha + len(hook)))
    for item in manifest.get("direct_edits", []):
        replacement = bytes(item["data"]); address = item["address"]
        check(item["name"] + " bytes from rebuilt VBF",
              app_bytes(address, len(replacement)) == replacement)
        allowed.update(range(address, address + len(replacement)))
    diffs = {APP_BASE + i for i in range(app["length"])
             if data[app["dataoff"] + i] != source[source_app["dataoff"] + i]}
    unexpected = sorted(diffs - allowed)
    check("OEM application diff limited to declared spans", not unexpected,
          "%d changed, %d unexpected" % (len(diffs), len(unexpected)))
    for block, original in zip(blocks, source_blocks):
        if block["start"] == APP_BASE: continue
        built = bytes(data[block["dataoff"]:block["dataoff"] + block["length"]])
        oem = bytes(source[original["dataoff"]:original["dataoff"] + original["length"]])
        check("non-application block 0x%X remains OEM" % block["start"], built == oem)
    bh = re.sub(rb"(file_checksum\s*=\s*0x)[0-9A-Fa-f]+", rb"\g<1>CHECKSUM", bytes(data[:data_start]))
    sh = re.sub(rb"(file_checksum\s*=\s*0x)[0-9A-Fa-f]+", rb"\g<1>CHECKSUM", bytes(source[:source_start]))
    check("VBF header differs only by file_checksum", bh == sh)

    tests = load_module("pseudo_tests", os.path.join(HERE, "test_stage2_model.py"))
    result = unittest.TextTestRunner(verbosity=0).run(
        unittest.defaultTestLoader.loadTestsFromModule(tests))
    check("pseudo-RS behavioral model regression suite",
          result.wasSuccessful(), "%d tests" % result.testsRun)
    acc_tests = load_module("accfix_tests", os.path.join(HERE, "test_accfix_model.py"))
    acc_result = unittest.TextTestRunner(verbosity=0).run(
        unittest.defaultTestLoader.loadTestsFromModule(acc_tests))
    check("ACC-FIX behavioral model regression suite",
          acc_result.wasSuccessful(), "%d tests" % acc_result.testsRun)

    os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
    import pyghidra, jpype
    pyghidra.start()
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.program.model.lang import RegisterValue
    from java.math import BigInteger
    project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
    program = project.openProgram("/", "flash_merged.bin", False)
    af = program.getAddressFactory().getDefaultAddressSpace(); listing = program.getListing()
    memory = program.getMemory(); context = program.getProgramContext()
    context_reg = program.getLanguage().getContextBaseRegister()
    vle = RegisterValue(context_reg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
    jbytes = jpype.JArray(jpype.JByte)
    transaction = program.startTransaction("verify pseudo-RS retained-run artifact")
    try:
        regions = []
        for name, item in manifest["blobs"].items():
            regions += [(name + " cave", item["cave_addr"], len(item["cave"]), item["disassembly"]),
                        (name + " hook", item["hook_addr"], len(item["hook"]), item["hook_disassembly"])]
        for item in manifest.get("direct_edits", []):
            regions.append((item["name"], item["address"], len(item["data"]),
                            item["disassembly"]))
        decoded = {}
        for name, address, length, expected in regions:
            artifact = app_bytes(address, length); start = af.getAddress(address)
            end = af.getAddress(address + length - 1)
            listing.clearCodeUnits(start, end, False); context.setRegisterValue(start, end, vle)
            memory.setBytes(start, jbytes([b if b < 128 else b - 256 for b in artifact]))
            DisassembleCommand(start, AddressSet(start, end), True).applyTo(program)
            insns = list(listing.getInstructions(AddressSet(start, end), True))
            roundtrip = b"".join(bytes(int(b) & 0xFF for b in ins.getBytes()) for ins in insns)
            texts = [str(ins).lower() for ins in insns]
            check(name + " VLE byte round-trip", roundtrip == artifact)
            check(name + " instruction stream", texts == [e["text"].lower() for e in expected],
                  "%d instructions" % len(texts))
            decoded[name] = texts
        for name, item in manifest["blobs"].items():
            texts = decoded[name + " hook"]
            check(name + " hook branches to declared cave",
                  len(texts) == 1 and text_has_address(texts[0], item["cave_addr"]),
                  texts[0] if texts else "none")

        def contains(name, *needles):
            return any(all(n.lower() in line for n in needles) for line in decoded[name + " cave"])
        def count(name, *needles):
            return sum(all(n.lower() in line for n in needles) for line in decoded[name + " cave"])
        def sequence(name, *expected):
            lines = decoded[name + " cave"]; exp = [e.lower() for e in expected]
            return any(lines[i:i + len(exp)] == exp for i in range(len(lines) - len(exp) + 1))

        check("walker and single packer each use exactly one balanced save frame",
              all(count(cave, "e_stwu", "r1", "-0x10") == 1 and
                  count(cave, "e_add16i", "r1", "r1", "0x10") == 1
                  for cave in ("cave2", "shutdown1")))
        expected_acc = {
            "enabled": True, "frame": "HS-CAN 0x030",
            "mailbox_cs": 0xFFFC0080, "hooks": [0xFC2C2, 0xFC440],
            "press_latch": 0x40011000,
            "pcm_status_0c0_d0": 0x40000707,
            "stored_speed_060_d6": 0x40000705,
            "resume_condition": "(0x0C0_d0 & 0x48) != 0 and 0x060_d6 != 0",
            "res_plus_source": "d1 bit6", "resume_target": "d5 bit5",
            "set_plus_target": "d5 bit7", "lim_source": "d1 bit5",
            "lim_target": "d6[6:5]=0b10", "edge_latched": True}
        check("ACC-FIX manifest is complete and pinned",
              manifest.get("acc_fix") == expected_acc)
        for cave, mbreg in (("shutdown1", "r10"), ("cave2", "r29")):
            check(cave + " gates ACC-FIX to HS 0x030 mailbox 0",
                  sequence(cave, "e_lis r0,0xfffc", "e_or2i r0,0x80",
                           "cmplw %s,r0" % mbreg))
            check(cave + " uses edge latch and both decoded PCM inputs",
                  contains(cave, "e_add16i", "r4", "0x1000") and
                  contains(cave, "e_add16i", "r4", "0x707") and
                  contains(cave, "e_add16i", "r4", "0x705") and
                  contains(cave, "e_andi.", "r0", "0x48"))
            check(cave + " remaps RES+ and clears its source bit",
                  contains(cave, "e_or2i", "r4", "0x20") and
                  contains(cave, "e_or2i", "r4", "0x80") and
                  contains(cave, "e_and2i.", "r0", "0xbf"))
            check(cave + " remaps LIM and clears its source bit",
                  contains(cave, "e_and2i.", "r4", "0x9f") and
                  contains(cave, "e_or2i", "r4", "0x40") and
                  contains(cave, "e_and2i.", "r0", "0xdf"))

        check("walker cave preserves r0/r3/r4 and balances stack",
              all(contains("cave2", "e_stw", r, "r1") and contains("cave2", "e_lwz", r, "r1")
                  for r in ("r0", "r3", "r4")) and
              contains("cave2", "e_stwu", "r1", "-0x10") and
              contains("cave2", "e_add16i", "r1", "0x10"))
        check("walker cave replays both displaced instructions",
              contains("cave2", "se_extzh", "r7") and contains("cave2", "se_sth", "r7", "r29"))
        for cave, mbreg in (("shutdown1", "r10"), ("cave2", "r29")):
            check(cave + " gates SHUTDOWN suppression to HS 0x150",
                  sequence(cave, "e_lis r0,0xfffc", "e_or2i r0,0xa0", "cmplw %s,r0" % mbreg))
            check(cave + " changes only command 6 and preserves upper bits",
                  sequence(cave, "e_lbz r4,0xa(%s)" % mbreg,
                           "e_andi. r0,r4,0x7", "se_cmpi r0,0x6") and
                  sequence(cave, "e_and2i. r4,0xf8", "e_stb r4,0xa(%s)" % mbreg))
        check("latch hold uses proven 0x44 output mask", contains("latch", "e_or2i", "r7", "0x44"))
        check("latch hold has no timed release", count("latch", "e_cmpl16i.") == 0)
        check("PCM hold forces HAL argument r4=1", contains("pcm", "se_li", "r4", "0x1"))
        check("PCM hold has no timed release", count("pcm", "e_cmpl16i.") == 0)
        check("PCM cave tail-calls GPIO HAL", any(text_has_address(x, 0x3B4D2) for x in decoded["pcm cave"]))

        check("entry gate requires LOCK, key outside, engine, ignition and PwPck 5",
              sequence("cave2", "e_lbz r0,0x7(r3)", "e_andi. r0,r0,0x1") and
              sequence("cave2", "e_lbz r0,0x1(r3)", "e_andi. r0,r0,0x80") and
              sequence("cave2", "e_lbz r0,0xc(r29)", "e_andi. r0,r0,0x80") and
              contains("cave2", "e_cmpli", "r0", "0x6") and
              sequence("cave2", "e_lbz r0,0x0(r4)", "se_cmpi r0,0x5"))
        check("pseudo exit reads committed RS enum 8",
              sequence("cave2", "e_lhz r0,0x0(r4)", "e_andi. r0,r0,0xf", "se_cmpi r0,0x8"))
        check("pseudo exit reads internal ignition-On >=6",
              sequence("cave2", "e_lbz r0,0x0(r4)", "e_cmpli cr0,r0,0x6") and
              contains("cave2", "e_bge", "cr0"))
        check("door unlock/open is not an exit input",
              not contains("cave2", "e_add16i", "0x931") and
              manifest.get("ignored_release") == ["DDM unlock", "driver-door open"])
        check("no gate or output-hook timed release remains",
              manifest.get("timed_release") is None and
              count("cave2", "e_cmpl16i.", "0x320") == 0 and
              count("latch", "e_cmpl16i.") == 0 and count("pcm", "e_cmpl16i.") == 0)

        check("PD13 cave targets only sampled bit5",
              sequence("pd13", "e_lis r26,0x4000", "e_add16i r26,r26,0x3aa4",
                       "e_lbz r25,0x0(r26)", "e_xori r25,r25,0x20",
                       "e_stb r25,0x0(r26)"))
        check("door cycle uses 4 open and 5 closed OEM 0x080 periods",
              contains("cave2", "e_cmpli", "r0", "0x4") and
              contains("cave2", "e_cmpli", "r0", "0x5"))
        check("RFA hook replays displaced frame allocation",
              decoded["rfa_rx cave"][0] == "e_stwu r1,-0x30(r1)")
        check("RFA injection publishes only LOCK and release",
              sequence("rfa_rx", "e_li r0,0x41", "e_stb r0,0x0(r1)") and
              sequence("rfa_rx", "se_li r0,0x0", "e_stb r0,0x0(r1)") and
              not sequence("rfa_rx", "e_li r0,0x8", "e_stb r0,0x0(r1)") and
              not sequence("rfa_rx", "e_li r0,0x18", "e_stb r0,0x0(r1)"))
        check("RFA release enters pseudo-DARK phase 9",
              sequence("rfa_rx", "e_li r0,0x9", "e_stb r0,0x7(r3)"))
        check("RFA transaction remains bounded fail-closed", contains("rfa_rx", "e_cmpl16i.", "r0", "0xc8"))
        check("authenticated trigger PKeyId is captured and assigned dynamically",
              sequence("cave2", "e_lbz r0,0x4(r4)", "e_stb r0,0x18(r3)") and
              sequence("rfa_rx", "e_add16i r3,r3,0x1218", "e_lbz r0,0x0(r3)",
                       "e_stb r0,0x4(r4)"))

        expected_cs = [0xFFFC40D0, 0xFFFC42C0, 0xFFFC4300,
                       0xFFFC4150]
        check("minimal pseudo gates present and diagnostic 0x295 gate removed",
              all(contains("cave2", "e_or2i", "r3", "0x%x" % (cs & 0xFFFF))
                  for cs in expected_cs) and
              not contains("cave2", "e_or2i", "r3", "0x4220") and
              not contains("cave2", "e_or2i", "r3", "0x4230"))
        check("pseudo sequencer ticks only on 0x080 and switches at cycle 5",
              contains("cave2", "e_or2i", "r4", "0x40d0") and
              sequence("cave2", "e_cmpli cr0,r0,0x5") and
              sequence("cave2", "e_li r0,0xa", "e_stb r0,0x7(r3)"))
        check("pseudo presentation never rewrites outgoing 0x3A",
              not sequence("cave2", "e_lis r3,0xfffc", "e_or2i r3,0x4090",
                           "cmplw r29,r3") and
              manifest.get("pseudo_rs", {}).get("door_frame") ==
              "OEM pass-through; PD13 input hook owns door/audio transition")
        check("manifest pins exact minimal climate-working pseudo recipe",
              manifest.get("pseudo_rs", {}).get("frames") ==
              [[cs, dark, rs] for cs, dark, rs in [
                  (0xFFFC40D0, [[1,3],[2,1],[3,62],[4,217],[5,1],[7,2]],
                   [[1,131],[2,0],[3,63],[4,217],[5,0],[7,2]]),
                  (0xFFFC42C0, [[0,17]], [[0,17]])]] and
              manifest.get("pseudo_rs", {}).get("masked_frames") == [
                  [0xFFFC4300, [[6,240,128]], [[6,240,128]]],
                  [0xFFFC4150, [[2,60,0]], [[2,60,0]]]] and
              manifest.get("pseudo_rs", {}).get("oem_live_frames") ==
              [0x295, 0x2A0])
        check("PwPck commit hook is phase-gated 5->8 with non-target pass-through",
              manifest.get("pwpck_substitution") == {
                  "hook": 0x49842, "cell": 0x40002F5A,
                  "active_from_phase": 9, "received_from": 5,
                  "committed_to": 8, "non_target_passthrough": True,
                  "pcm_hs_wire_traffic_unchanged": True} and
              sequence("pwpck", "e_lbz r0,0x7(r4)",
                       "e_cmpli cr0,r0,0x9") and
              sequence("pwpck", "se_cmpi r3,0x5") and
              sequence("pwpck", "se_li r3,0x8") and
              sequence("pwpck", "e_stb r3,0x23a(r31)"))
        check("PwPck cave preserves live registers and replays OEM commit",
              all(contains("pwpck", "e_stw", reg, "r1") and
                  contains("pwpck", "e_lwz", reg, "r1")
                  for reg in ("r0", "r4", "r5")) and
              decoded["pwpck cave"][-2] == "e_stb r3,0x23a(r31)")
        check("physical interior-light relay code remains OEM",
              manifest.get("interior_light_suppression") is None and
              0x41414 not in hooks and
              app_bytes(0x41414, 4) == bytes.fromhex("311E3D14"))
        check("outgoing 0x415 forces only PwPck high nibble to 8",
              count("cave2", "e_lbz", "r0", "0xe(r29)") == 2 and
              count("cave2", "e_andi.", "r0", "0xf") >= 2 and
              count("cave2", "e_or2i", "r0", "0x80") >= 2 and
              count("cave2", "e_stb", "r0", "0xe(r29)") == 2)
        check("outgoing 0x1E0 clears only rheostat brightness mask 0x3C",
              count("cave2", "e_lbz", "r0", "0xa(r29)") >= 2 and
              count("cave2", "e_andi.", "r0", "0xc3") == 2 and
              count("cave2", "e_stb", "r0", "0xa(r29)") >= 2)
        check("SCL-local native-RS view is manifest-pinned",
              manifest.get("scl_native_view") == {
                  "global_cell": 0x40003CB1, "global_cell_unchanged": True,
                  "bit": 7, "active_from_phase": 2,
                  "hooks": [0xB3262, 0xB34AA, 0xB363C],
                  "returns": [0xB3266, 0xB34AE, 0xB3640],
                  "scope": "three SCL-supervisor reads only",
                  "non_pseudo_passthrough": True})
        for name in ("scl_view1", "scl_view2", "scl_view3"):
            check(name + " replays OEM CB1 load and phase-gates bit7",
                  count(name, "e_lbz", "r4", "0x3cb1(r4)") == 1 and
                  count(name, "e_or2i", "r4", "0x80") == 1 and
                  sequence(name, "e_lwz r0,0x0(r3)",
                           "e_lis r5,0x484f", "e_or2i r5,0x4c44",
                           "cmplw r0,r5") and
                  contains(name, "e_lbz", "r0", "0x7(r3)") and
                  contains(name, "e_cmpli", "r0", "0x2"))
            check(name + " preserves scratch registers and balances stack",
                  all(contains(name, "e_stw", reg, "r1") and
                      contains(name, "e_lwz", reg, "r1")
                      for reg in ("r0", "r3", "r5")) and
                  count(name, "e_stwu", "r1", "-0x10") == 1 and
                  count(name, "e_add16i", "r1", "r1", "0x10") == 1)
        check("diagnostic telemetry is removed from final build",
              manifest.get("scl_safety_diagnostic") is None and
              not contains("cave2", "e_or2i", "r3", "0x4220"))
        check("PC13 control functions are not hooked or edited",
              0x42FA0 not in hooks and 0x42FD2 not in hooks and
              app_bytes(0x42FA0, 4) == bytes.fromhex("182106E8"))
        check("lockless native-RS patch is manifest-pinned and session-aware",
              manifest.get("native_rs_entry") == {
                  "mode": "physical RS without prerequisite LOCK",
                  "hook": 0xADF5E,
                  "accepted_state": 2,
                  "inactive_enum_map": [8, 1],
                  "native_session_passthrough": True,
                  "pseudo_mode_passthrough": True,
                  "pseudo_exit_inhibit": 0x4001121A,
                  "inhibit_clear": "committed RKE enum returns to zero"})
        check("lockless RS cave passes through during pseudo/native sessions",
              sequence("rs_doubleclick", "e_add16i r3,r3,0x121a",
                       "e_lbz r0,0x0(r3)", "se_cmpi r0,0x0") and
              sequence("rs_doubleclick", "e_lwz r0,0x0(r3)",
                       "e_lis r3,0x484f", "e_or2i r3,0x4c44", "cmplw r0,r3") and
              sequence("rs_doubleclick", "e_add16i r3,r3,0x3cb0",
                       "e_lbz r3,0x0(r3)", "e_andi. r3,r3,0x80"))
        check("lockless RS cave maps only inactive enum 8 to OEM enum 1",
              count("rs_doubleclick", "se_lhz", "r0", "0x2(r4)") == 2 and
              count("rs_doubleclick", "se_andi", "r0", "0xf") == 2 and
              contains("rs_doubleclick", "se_cmpi", "r0", "0x8") and
              contains("rs_doubleclick", "se_li", "r0", "0x1"))
        check("accepted lockless-RS transition targets native state 2",
              decoded.get("rs_state6_to_state2") == ["se_li r0,0x2"])
        check("pseudo RS shutdown inhibit is set until committed release",
              sequence("cave2", "e_add16i r4,r4,0x121a",
                       "se_li r0,0x1", "e_stb r0,0x0(r4)") and
              sequence("cave2", "e_cmpl16i. r0,0x0") and
              sequence("cave2", "e_add16i r4,r4,0x121a",
                       "se_li r0,0x0", "e_stb r0,0x0(r4)"))
    finally:
        program.endTransaction(transaction, False)
        project.close()

    print("=" * 88)
    print("RESULT: %s (%d pass, %d fail)" %
          ("ALL CHECKS PASSED" if failures == 0 else "FAILURES", passes, failures))
    print("=" * 88)


if __name__ == "__main__":
    status = 1
    try:
        main(); status = 0 if failures == 0 else 1
    except Exception:
        traceback.print_exc(); status = 1
    sys.stdout.flush(); sys.stderr.flush(); os._exit(status)
