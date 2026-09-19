#!/usr/bin/env python3
"""Independent verifier for the ignition-OFF/output-hold test VBF."""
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
BUILT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-bench.VBF")
INFO = os.path.join(HERE, "build_info_hold_outputs.json")
BLOBS = os.path.join(HERE, "hold_outputs_blobs.json")
OWNER = os.path.join(ROOT, "backups", "owner-backup-20260911T090300Z",
                     "cflash.bin")
VBFTOOL = os.path.expanduser(
    "~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


common = load_module("hold_outputs_common_verify",
                     os.path.join(HERE, "hold_outputs_common.py"))
results = []


def check(name, condition, detail=""):
    ok = bool(condition)
    results.append(ok)
    print("  %-55s %s%s" %
          (name, "PASS" if ok else "FAIL", "  " + detail if detail else ""))
    return ok


def run_tool(args):
    proc = subprocess.run([sys.executable, VBFTOOL] + args, cwd=ROOT,
                          text=True, capture_output=True)
    if proc.stdout:
        print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, end="", file=sys.stderr)
    check("vbftool " + args[0], proc.returncode == 0,
          "exit=%d" % proc.returncode)
    return proc


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def merged(vbf, output):
    proc = subprocess.run(
        [sys.executable, VBFTOOL, "merge", vbf, "-o", output,
         "--lo", "0", "--hi", "0x140000"],
        cwd=ROOT, text=True, capture_output=True)
    if proc.returncode:
        print(proc.stdout, proc.stderr)
        raise RuntimeError("merge failed")


def model_verification():
    print("\n=== exhaustive behavioral model ===")
    # Every possible source byte: only b2/b6 may be raised.
    for value in range(256):
        s = common.ModelState()
        got, s = common.latch_tick(s, common.MAGIC, value)
        if got != (value | 0x44) or ((got ^ value) & ~0x44):
            return check("all 256 latch bytes preserve non-target bits", False,
                         "value=0x%02X got=0x%02X" % (value, got))
    check("all 256 latch bytes preserve non-target bits", True)

    s = common.ModelState(mode_req=1, hook_seen=1)
    forced = []
    for _ in range(common.OFF_TICK_LIMIT + 1):
        ign, s = common.ignition_tick(s, common.MAGIC, 7)
        forced.append(ign)
    check("exactly OFF_TICK_LIMIT forced ticks",
          forced[:-1] == [1] * common.OFF_TICK_LIMIT and forced[-1] == 7,
          "limit=%d" % common.OFF_TICK_LIMIT)
    check("expiry latches and counter clears",
          s.off_expired == 1 and s.off_ticks == 0)
    ign, s = common.ignition_tick(s, common.MAGIC, 7)
    check("expired state cannot immediately re-enter", ign == 7)
    s.mode_req = 0
    ign, s = common.ignition_tick(s, common.MAGIC, 7)
    check("mode zero rearms without altering OEM ignition",
          ign == 7 and s.off_expired == 0 and s.off_ticks == 0)


def main():
    with open(INFO) as fh:
        info = json.load(fh)
    with open(BLOBS) as fh:
        blobs = json.load(fh)

    print("=== artifact identity and VBF integrity ===")
    check("stock SHA-256", sha256(STOCK) == info["source_sha256"])
    actual_sha = sha256(BUILT)
    check("built SHA-256", actual_sha == info["sha256"], actual_sha)
    run_tool(["verify", BUILT])
    run_tool(["sum8", BUILT, "--at", "0x13FFFE", "--start", "0x10000",
              "--end", "0x13FFFE", "--end-img", "0x140000"])
    run_tool(["diff", STOCK, BUILT])

    with tempfile.TemporaryDirectory(prefix="hold-vbf-") as td:
        stock_bin = os.path.join(td, "stock.bin")
        built_bin = os.path.join(td, "built.bin")
        merged(STOCK, stock_bin)
        merged(BUILT, built_bin)
        stock = open(stock_bin, "rb").read()
        built = open(built_bin, "rb").read()
        owner = open(OWNER, "rb").read()

        print("\n=== byte guards and exact OEM diff ===")
        allowed = {0x13FFFE, 0x13FFFF}
        expected_diffs = {0x13FFFE, 0x13FFFF}
        for edit in info["edits"]:
            addr, length = edit["address"], edit["length"]
            allowed.update(range(addr, addr + length))
        for name, b in blobs["hooks"].items():
            h = b["hook_addr"]
            oem = bytes(b["oem_hook"])
            cave_addr = b["cave_addr"]
            cave = bytes(b["cave"])
            check("%s owner/build OEM hook agree" % name,
                  owner[h:h + len(oem)] == oem == stock[h:h + len(oem)])
            check("%s rebuilt hook exact" % name,
                  built[h:h + len(b["hook"])] == bytes(b["hook"]))
            check("%s rebuilt cave exact" % name,
                  built[cave_addr:cave_addr + len(cave)] == cave)
            check("%s owner cave was FF" % name,
                  owner[cave_addr:cave_addr + len(cave)] == b"\xFF" * len(cave))
        for edit in info["edits"]:
            a, n = edit["address"], edit["length"]
            expected_diffs.update(i for i in range(a, a + n)
                                  if stock[i] != built[i])
        actual_diffs = {i for i, (a, b) in enumerate(zip(stock, built)) if a != b}
        unexpected = sorted(actual_diffs - allowed)
        missing = sorted(expected_diffs - actual_diffs)
        check("OEM diff has zero unexpected bytes", not unexpected,
              "diff=%d unexpected=%d" % (len(actual_diffs), len(unexpected)))
        check("all expected changed bytes are present", not missing,
              "missing=%d" % len(missing))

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
        A = lambda x: af.getAddress(x)
        mem = program.getMemory()
        listing = program.getListing()
        context = program.getProgramContext()
        ctxreg = program.getLanguage().getContextBaseRegister()
        vle = RegisterValue(ctxreg, BigInteger("20000000", 16),
                            BigInteger("FFFFFFFF", 16))
        JB = jpype.JArray(jpype.JByte)
        as_jbytes = lambda data: JB([x if x < 128 else x - 256 for x in data])
        tx = program.startTransaction("verify rebuilt hold outputs")
        try:
            # Stock-project reference control for the complete scratch allocation.
            rm = program.getReferenceManager()
            scratch_refs = sum(len(list(rm.getReferencesTo(A(a))))
                               for a in range(0x40011100, 0x4001110A))
            check("scratch 0x40011100..09 has zero stock references",
                  scratch_refs == 0, "refs=%d" % scratch_refs)

            for name, blob in blobs["hooks"].items():
                c = blob["cave_addr"]
                cave = built[c:c + blob["cave_len"]]
                h = blob["hook_addr"]
                hook = built[h:h + 4]
                listing.clearCodeUnits(A(c), A(c + len(cave) - 1), False)
                listing.clearCodeUnits(A(h), A(h + 3), False)
                context.setRegisterValue(A(c), A(c + len(cave) + 4), vle)
                mem.setBytes(A(c), as_jbytes(cave))
                mem.setBytes(A(h), as_jbytes(hook))
                DisassembleCommand(A(c), AddressSet(A(c), A(c + len(cave) - 1)), True).applyTo(program)
                DisassembleCommand(A(h), AddressSet(A(h), A(h + 3)), True).applyTo(program)
                insns = list(listing.getInstructions(
                    AddressSet(A(c), A(c + len(cave) - 1)), True))
                decoded = b"".join(bytes(int(x) & 0xFF for x in ins.getBytes())
                                   for ins in insns)
                check("%s rebuilt cave fully disassembles" % name,
                      decoded == cave, "%d instructions" % len(insns))
                expected = blob["disassembly"]
                actual = [(ins.getAddress().getOffset(),
                           bytes(int(x) & 0xFF for x in ins.getBytes()).hex(),
                           str(ins)) for ins in insns]
                wanted = [(x["addr"], x["bytes"], x["text"])
                          for x in expected]
                check("%s rebuilt disassembly equals assembler round-trip" % name,
                      actual == wanted)
                hook_ins = listing.getInstructionAt(A(h))
                hook_text = str(hook_ins).lower() if hook_ins else ""
                check("%s hook branches to generated cave" % name,
                      hook_ins is not None and "%x" % c in
                      hook_text.replace("0x", ""), hook_text)
                text = "\n".join(str(ins).lower() for ins in insns)
                if name == "latch":
                    semantic = ("e_or2i r7,0x44" in text and
                                "e_stb r4,0x5(r3)" in text and
                                "452ac" in text)
                elif name == "pcm":
                    semantic = ("se_li r4,0x1" in text and
                                "3b4d2" in text)
                else:
                    semantic = ("e_cmpl16i. r0,0x1f4" in text and
                                "se_li r5,0x1" in text and
                                "e_stb r0,0x6(r4)" in text and
                                "e_sth r0,0x8(r4)" in text and
                                "e_lis r3,0x4000" in text and
                                "6a69e" in text)
                check("%s semantic anchors present" % name, semantic)
        finally:
            program.endTransaction(tx, False)
            project.close()

    model_verification()

    print("\n=== host/model unit tests ===")
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "-v",
         "work/ign-relay/test_hold_outputs_model.py",
         "work/ign-relay/test_hold_outputs_host.py"],
        cwd=ROOT, text=True)
    check("all unit tests", proc.returncode == 0)

    print("\n" + "=" * 74)
    ok = all(results)
    print("RESULT:", "ALL CHECKS PASSED" if ok else "FAILURES PRESENT")
    print("SHA-256:", sha256(BUILT))
    print("=" * 74)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
