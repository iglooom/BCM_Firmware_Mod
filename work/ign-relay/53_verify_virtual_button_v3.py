#!/usr/bin/env python3
"""Independent V3 verifier: integrity, diff, disassembly and waveform model."""
import hashlib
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
BUILT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-v3.VBF")
OWNER = os.path.join(ROOT, "backups", "owner-backup-20260911T090300Z", "cflash.bin")
TOOL = os.path.expanduser("~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
INFO = json.load(open(os.path.join(HERE, "build_info_virtual_button_v3.json")))
BUTTON = json.load(open(os.path.join(HERE, "virtual_button_v3_blobs.json")))
HOLD = json.load(open(os.path.join(HERE, "hold_outputs_blobs.json")))
checks = []


def check(name, ok, detail=""):
    checks.append(bool(ok)); print("  %-58s %s%s" %
        (name, "PASS" if ok else "FAIL", "  " + detail if detail else ""))


def sha(path): return hashlib.sha256(open(path, "rb").read()).hexdigest()


def run(args):
    p = subprocess.run([sys.executable, TOOL] + args, cwd=ROOT, text=True,
                       capture_output=True)
    print(p.stdout, end="")
    if p.stderr: print(p.stderr, end="", file=sys.stderr)
    check("vbftool " + args[0], p.returncode == 0)


def merge(vbf, out):
    subprocess.run([sys.executable, TOOL, "merge", vbf, "-o", out,
                    "--lo", "0", "--hi", "0x140000"], cwd=ROOT,
                   check=True, capture_output=True)


def main():
    print("=== integrity ===")
    check("source SHA-256", sha(STOCK) == INFO["source_sha256"])
    check("artifact SHA-256", sha(BUILT) == INFO["sha256"], sha(BUILT))
    run(["verify", BUILT])
    run(["sum8", BUILT, "--at", "0x13FFFE", "--start", "0x10000",
         "--end", "0x13FFFE", "--end-img", "0x140000"])
    run(["diff", STOCK, BUILT])

    with tempfile.TemporaryDirectory() as td:
        so, bo = os.path.join(td, "s.bin"), os.path.join(td, "b.bin")
        merge(STOCK, so); merge(BUILT, bo)
        stock, built, owner = open(so,"rb").read(), open(bo,"rb").read(), open(OWNER,"rb").read()
        print("\n=== exact edits ===")
        allowed = {0x13FFFE, 0x13FFFF}
        for e in INFO["edits"]: allowed.update(range(e["address"], e["address"] + e["length"]))
        actual = {i for i,(a,b) in enumerate(zip(stock,built)) if a != b}
        check("zero unexpected OEM-diff bytes", not (actual - allowed),
              "diff=%d unexpected=%d" % (len(actual), len(actual-allowed)))
        for name in ("latch", "pcm"):
            b = HOLD["hooks"][name]; h=b["hook_addr"]; c=b["cave_addr"]
            check(name + " owner hook guard", owner[h:h+4] == bytes(b["oem_hook"]))
            check(name + " rebuilt hook/cave exact",
                  built[h:h+4] == bytes(b["hook"]) and
                  built[c:c+len(b["cave"])] == bytes(b["cave"]))
        h,c=BUTTON["hook_addr"],BUTTON["cave_addr"]
        check("button owner/build hook guard",
              owner[h:h+4] == stock[h:h+4] == bytes(BUTTON["oem_hook"]))
        check("button rebuilt hook/cave exact",
              built[h:h+4] == bytes(BUTTON["hook"]) and
              built[c:c+len(BUTTON["cave"])] == bytes(BUTTON["cave"]))
        check("button owner cave was FF",
              owner[c:c+len(BUTTON["cave"])] == b"\xFF"*len(BUTTON["cave"]))

        print("\n=== rebuilt VLE ===")
        pyghidra.start()
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.base.project import GhidraProject
        from ghidra.program.model.address import AddressSet
        from ghidra.program.model.lang import RegisterValue
        from java.math import BigInteger
        p=GhidraProject.openProject(os.path.join(ROOT,"ghidra_proj"),"BCM_C1MCA",False)
        pr=p.openProgram("/","flash_merged.bin",False); af=pr.getAddressFactory().getDefaultAddressSpace(); A=lambda x:af.getAddress(x)
        mem=pr.getMemory(); L=pr.getListing(); ctx=pr.getProgramContext(); reg=pr.getLanguage().getContextBaseRegister(); JB=jpype.JArray(jpype.JByte)
        j=lambda d:JB([x if x<128 else x-256 for x in d]); tx=pr.startTransaction("v2 verify")
        try:
            rm=pr.getReferenceManager(); refs=sum(len(list(rm.getReferencesTo(A(x)))) for x in range(0x40011100,0x4001110C))
            check("scratch 0x40011100..0B zero stock references", refs==0, "refs=%d"%refs)
            cave=built[c:c+BUTTON["cave_len"]]; hook=built[h:h+4]
            L.clearCodeUnits(A(c),A(c+len(cave)-1),False); L.clearCodeUnits(A(h),A(h+3),False)
            ctx.setRegisterValue(A(c),A(c+len(cave)+4),RegisterValue(reg,BigInteger("20000000",16),BigInteger("FFFFFFFF",16)))
            mem.setBytes(A(c),j(cave));mem.setBytes(A(h),j(hook))
            DisassembleCommand(A(c),AddressSet(A(c),A(c+len(cave)-1)),True).applyTo(pr);DisassembleCommand(A(h),AddressSet(A(h),A(h+3)),True).applyTo(pr)
            ins=list(L.getInstructions(AddressSet(A(c),A(c+len(cave)-1)),True)); dec=b"".join(bytes(int(x)&255 for x in i.getBytes()) for i in ins)
            check("button cave fully disassembles",dec==cave,"%d instructions"%len(ins))
            actual_dis=[(i.getAddress().getOffset(),bytes(int(x)&255 for x in i.getBytes()).hex(),str(i)) for i in ins]
            wanted=[(x["addr"],x["bytes"],x["text"]) for x in BUTTON["disassembly"]]
            check("rebuilt disassembly equals assembler round-trip",actual_dis==wanted)
            ht=str(L.getInstructionAt(A(h))).lower(); check("hook reaches button cave","%x"%c in ht.replace("0x",""),ht)
            text="\n".join(str(i).lower() for i in ins)
            anchors=("e_cmpl16i. r4,0x18","e_cmpl16i. r4,0x3","e_cmpl16i. r4,0x16",
                     "e_stb r4,0xb(r3)","e_addi r28,r3,0xb",
                     "e_lis r28,0x4000","e_add16i r28,r28,0x3bac","6a78e")
            check("button semantic anchors present",all(a in text for a in anchors))
        finally: pr.endTransaction(tx,False);p.close()

    print("\n=== model tests ===")
    u=subprocess.run([sys.executable,"-m","unittest","-v","work/ign-relay/test_virtual_button_v3_model.py"],cwd=ROOT)
    check("V3 waveform unit tests",u.returncode==0)
    print("\nRESULT:","ALL CHECKS PASSED" if all(checks) else "FAILURES")
    print("SHA-256:",sha(BUILT)); return 0 if all(checks) else 1


if __name__=="__main__":
    try: sys.exit(main())
    except Exception: traceback.print_exc();sys.exit(2)
