#!/usr/bin/env python3
"""Independent V4 verifier: integrity, exact diff, VLE and behavior model."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import traceback

os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
import jpype
import pyghidra

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
STOCK = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
BUILT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-v4.VBF")
OWNER = os.path.join(ROOT, "backups", "owner-backup-20260911T090300Z", "cflash.bin")
TOOL = os.path.expanduser("~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
INFO = json.load(open(os.path.join(HERE, "build_info_raw_contact_v4.json")))
CONTACT = json.load(open(os.path.join(HERE, "raw_contact_v4_blobs.json")))
HOLD = json.load(open(os.path.join(HERE, "hold_outputs_blobs.json")))
checks = []


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


common = load_module("raw_contact_v4_verify",
                     os.path.join(HERE, "raw_contact_v4_common.py"))


def check(name, ok, detail=""):
    checks.append(bool(ok))
    print("  %-62s %s%s" %
          (name, "PASS" if ok else "FAIL", "  " + detail if detail else ""))


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run_tool(args):
    proc = subprocess.run([sys.executable, TOOL] + args, cwd=ROOT,
                          text=True, capture_output=True)
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    check("vbftool " + args[0], proc.returncode == 0, "exit=%d" % proc.returncode)


def merge(vbf, out):
    subprocess.run([sys.executable, TOOL, "merge", vbf, "-o", out,
                    "--lo", "0", "--hi", "0x140000"], cwd=ROOT,
                   check=True, capture_output=True)


def model_checks():
    print("\n=== executable behavior model ===")
    state = common.ModelState(mode_req=1, latch_hook_seen=1)
    got = []
    for _ in range(common.PRESS_TICKS + 1):
        value, state = common.raw_input_tick(state, common.MAGIC, 0x8123)
        got.append(value)
    check("exactly PRESS_TICKS raw-contact-high writes",
          got[:-1] == [0x8123 | common.CONTACT_MASK] * common.PRESS_TICKS and
          got[-1] == 0x8123)
    check("bounded pulse expires and clears counter",
          state.expired == 1 and state.sequence_tick == 0)

    preserved = True
    for value in range(0x10000):
        s = common.ModelState(mode_req=1, latch_hook_seen=1)
        forced, _ = common.raw_input_tick(s, common.MAGIC, value)
        if ((forced ^ value) & ~common.CONTACT_MASK) != 0:
            preserved = False
            break
    check("all 65536 words preserve every non-contact bit", preserved)

    s = common.ModelState(mode_req=1, latch_hook_seen=0)
    value, s = common.raw_input_tick(s, common.MAGIC, 0x1234)
    check("output-hold readiness gates injection",
          value == 0x1234 and s.sequence_tick == 0)
    s = common.ModelState(mode_req=0, latch_hook_seen=1,
                          expired=1, sequence_tick=9)
    value, s = common.raw_input_tick(s, common.MAGIC, 0x4321)
    check("mode zero is passthrough and explicit rearm",
          value == 0x4321 and s.expired == 0 and s.sequence_tick == 0)


def main():
    print("=== artifact identity and VBF integrity ===")
    check("source SHA-256", sha(STOCK) == INFO["source_sha256"])
    check("artifact SHA-256", sha(BUILT) == INFO["sha256"], sha(BUILT))
    run_tool(["verify", BUILT])
    run_tool(["sum8", BUILT, "--at", "0x13FFFE", "--start", "0x10000",
              "--end", "0x13FFFE", "--end-img", "0x140000"])
    run_tool(["diff", STOCK, BUILT])

    with tempfile.TemporaryDirectory(prefix="raw-contact-v4-") as td:
        stock_path, built_path = os.path.join(td, "stock.bin"), os.path.join(td, "built.bin")
        merge(STOCK, stock_path)
        merge(BUILT, built_path)
        stock = open(stock_path, "rb").read()
        built = open(built_path, "rb").read()
        owner = open(OWNER, "rb").read()

        print("\n=== byte guards and exact OEM diff ===")
        allowed = {0x13FFFE, 0x13FFFF}
        for edit in INFO["edits"]:
            allowed.update(range(edit["address"], edit["address"] + edit["length"]))
        actual = {i for i, (before, after) in enumerate(zip(stock, built)) if before != after}
        check("OEM diff has zero unexpected bytes", not (actual - allowed),
              "diff=%d unexpected=%d" % (len(actual), len(actual - allowed)))
        expected = {0x13FFFE, 0x13FFFF}
        for edit in INFO["edits"]:
            start, end = edit["address"], edit["address"] + edit["length"]
            expected.update(i for i in range(start, end) if stock[i] != built[i])
        check("all expected changed bytes are present", expected == actual,
              "expected=%d actual=%d" % (len(expected), len(actual)))

        for name in ("latch", "pcm"):
            blob = HOLD["hooks"][name]
            hook, cave = blob["hook_addr"], blob["cave_addr"]
            check(name + " owner/build OEM hook guard",
                  owner[hook:hook + 4] == stock[hook:hook + 4] == bytes(blob["oem_hook"]))
            check(name + " rebuilt hook/cave exact",
                  built[hook:hook + 4] == bytes(blob["hook"]) and
                  built[cave:cave + len(blob["cave"])] == bytes(blob["cave"]))

        hook, cave = CONTACT["hook_addr"], CONTACT["cave_addr"]
        check("raw-contact owner/build hook guard",
              owner[hook:hook + 4] == stock[hook:hook + 4] == bytes(CONTACT["oem_hook"]))
        check("raw-contact stock successor is e_sth r7,0x7a06(r6)",
              owner[0x4051C:0x40520] == stock[0x4051C:0x40520] == bytes.fromhex("5CE67A06"))
        check("raw-contact rebuilt hook/cave exact",
              built[hook:hook + 4] == bytes(CONTACT["hook"]) and
              built[cave:cave + len(CONTACT["cave"])] == bytes(CONTACT["cave"]))
        check("raw-contact owner cave was virgin FF",
              owner[cave:cave + len(CONTACT["cave"])] == b"\xFF" * len(CONTACT["cave"]))

        print("\n=== rebuilt-image VLE disassembly ===")
        pyghidra.start()
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.base.project import GhidraProject
        from ghidra.program.model.address import AddressSet
        from ghidra.program.model.lang import RegisterValue
        from java.math import BigInteger

        project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"),
                                            "BCM_C1MCA", False)
        program = project.openProgram("/", "flash_merged.bin", False)
        af = program.getAddressFactory().getDefaultAddressSpace()
        A = lambda value: af.getAddress(value)
        memory = program.getMemory()
        listing = program.getListing()
        context = program.getProgramContext()
        ctxreg = program.getLanguage().getContextBaseRegister()
        JB = jpype.JArray(jpype.JByte)
        as_jbytes = lambda data: JB([x if x < 128 else x - 256 for x in data])
        tx = program.startTransaction("verify V4 raw contact")
        try:
            rm = program.getReferenceManager()
            refs = sum(len(list(rm.getReferencesTo(A(addr))))
                       for addr in range(0x40011100, 0x4001110B))
            check("scratch 0x40011100..0A has zero stock references", refs == 0,
                  "refs=%d" % refs)
            cave_bytes = built[cave:cave + CONTACT["cave_len"]]
            hook_bytes = built[hook:hook + 4]
            listing.clearCodeUnits(A(cave), A(cave + len(cave_bytes) - 1), False)
            listing.clearCodeUnits(A(hook), A(hook + 3), False)
            context.setRegisterValue(A(cave), A(cave + len(cave_bytes) + 4),
                                     RegisterValue(ctxreg, BigInteger("20000000", 16),
                                                   BigInteger("FFFFFFFF", 16)))
            memory.setBytes(A(cave), as_jbytes(cave_bytes))
            memory.setBytes(A(hook), as_jbytes(hook_bytes))
            DisassembleCommand(A(cave), AddressSet(A(cave), A(cave + len(cave_bytes) - 1)), True).applyTo(program)
            DisassembleCommand(A(hook), AddressSet(A(hook), A(hook + 3)), True).applyTo(program)
            insns = list(listing.getInstructions(AddressSet(A(cave), A(cave + len(cave_bytes) - 1)), True))
            decoded = b"".join(bytes(int(x) & 0xFF for x in ins.getBytes()) for ins in insns)
            check("raw-contact cave fully disassembles", decoded == cave_bytes,
                  "%d instructions" % len(insns))
            actual_dis = [(ins.getAddress().getOffset(),
                           bytes(int(x) & 0xFF for x in ins.getBytes()).hex(), str(ins))
                          for ins in insns]
            wanted_dis = [(item["addr"], item["bytes"], item["text"])
                          for item in CONTACT["disassembly"]]
            check("rebuilt disassembly equals assembler round-trip", actual_dis == wanted_dis)
            hook_text = str(listing.getInstructionAt(A(hook))).lower()
            check("raw-contact hook reaches generated cave",
                  "%x" % cave in hook_text.replace("0x", ""), hook_text)
            text = "\n".join(str(ins).lower() for ins in insns)
            anchors = ("e_lbz r4,0x5(r3)", "e_cmpl16i. r4,0x3c",
                       "e_or2i r7,0x6000", "e_stb r4,0xa(r3)",
                       "e_lis r6,0x4000", "4051c")
            check("raw-contact semantic anchors present",
                  all(anchor in text for anchor in anchors))
            check("displaced OEM instruction replayed immediately before return",
                  str(insns[-2]).lower() == "e_lis r6,0x4000" and
                  "4051c" in str(insns[-1]).lower())
        finally:
            program.endTransaction(tx, False)
            project.close()

    model_checks()
    print("\n=== host/model regression tests ===")
    proc = subprocess.run([sys.executable, "-m", "unittest", "-v",
                           "work/ign-relay/test_raw_contact_v4_model.py",
                           "work/ign-relay/test_raw_contact_v4_host.py",
                           "work/ign-relay/test_hold_outputs_model.py",
                           "work/ign-relay/test_hold_outputs_host.py"], cwd=ROOT)
    check("all V4 and output-hold tests", proc.returncode == 0)
    print("\n" + "=" * 78)
    ok = all(checks)
    print("RESULT:", "ALL CHECKS PASSED" if ok else "FAILURES PRESENT")
    print("SHA-256:", sha(BUILT))
    print("=" * 78)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
