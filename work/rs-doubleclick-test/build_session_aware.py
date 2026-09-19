#!/usr/bin/env python3
"""Build session-aware native RS double-click test VBF."""
import hashlib
import os
import subprocess
import sys
import traceback

import jpype
import pyghidra

ROOT = "/home/gl/Projects/ford/BCM/Research"
SOURCE = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTPUT = os.path.join(ROOT, "work", "rs-doubleclick-test",
                      "JV6T-14C094-AD_rs-doubleclick-session-aware.VBF")
IMAGE = os.path.join(ROOT, "backups", "owner-backup-20260911T090300Z", "cflash.bin")
VBFTOOL = os.path.expanduser(
    "~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
SOURCE_SHA256 = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"
HOOK = 0x0ADF5E
RETURN = 0x0ADF62
STATE_TARGET = 0x0ADF92
CAVE = 0x11B000
SESSION_LATCH = 0x40003CB0


def signed_low(address):
    low = address & 0xFFFF
    return "-0x%04X" % (0x10000 - low) if low & 0x8000 else "0x%04X" % low


def main():
    source_hash = hashlib.sha256(open(SOURCE, "rb").read()).hexdigest()
    if source_hash != SOURCE_SHA256:
        raise RuntimeError("wrong OEM source: " + source_hash)
    image = open(IMAGE, "rb").read()
    if image[HOOK:HOOK + 4] != bytes.fromhex("A1042EF0"):
        raise RuntimeError("hook OEM bytes mismatch")
    if image[STATE_TARGET:STATE_TARGET + 2] != bytes.fromhex("4870"):
        raise RuntimeError("state target OEM bytes mismatch")
    if image[CAVE:CAVE + 0x100] != b"\xFF" * 0x100:
        raise RuntimeError("code cave is not empty OEM 0xFF")

    os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
    pyghidra.start()
    from ghidra.base.project import GhidraProject
    from ghidra.app.plugin.assembler import Assemblers
    from ghidra.app.plugin.assembler.sleigh.sem import AssemblyPatternBlock

    project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj_fullflash"),
                                        "BCM_OwnerFlash", True)
    try:
        program = project.openProgram("/", "cflash.bin", True)
        af = program.getAddressFactory().getDefaultAddressSpace()
        assembler = Assemblers.getAssembler(program.getLanguage())
        jbytes = jpype.JArray(jpype.JByte)
        context = AssemblyPatternBlock.fromBytes(0, jbytes([0x20, 0, 0, 0]))

        def asm1(address, text):
            return bytes(int(x) & 0xFF for x in assembler.assembleLine(
                af.getAddress(address), text, context))

        items = [
            "e_stwu r1,-0x10(r1)",
            "e_stw r3,0xC(r1)",
            "se_lhz r0,0x2(r4)",
            "se_andi r0,0xF",
            "e_lis r3,0x%04X" % ((SESSION_LATCH >> 16) & 0xFFFF),
            "e_add16i r3,r3,%s" % signed_low(SESSION_LATCH),
            "e_lbz r3,0x0(r3)",
            "e_andi. r3,r3,0x80",
            ("BNE", "RESTORE"),
            "se_cmpi r0,0x8",
            ("BNE", "RESTORE"),
            "se_li r0,0x1",
            ("LABEL", "RESTORE"),
            "e_lwz r3,0xC(r1)",
            "e_add16i r1,r1,0x10",
            "e_b 0x%X" % RETURN,
        ]

        labels = {}
        addresses = []
        address = CAVE
        for item in items:
            if isinstance(item, tuple) and item[0] == "LABEL":
                labels[item[1]] = address
                continue
            addresses.append(address)
            probe = ("e_bne cr0,0x%X" % (address + 8)
                     if isinstance(item, tuple) else item)
            address += len(asm1(address, probe))

        blob = bytearray()
        address_index = 0
        listing = []
        for item in items:
            if isinstance(item, tuple) and item[0] == "LABEL":
                continue
            address = addresses[address_index]
            address_index += 1
            text = ("e_bne cr0,0x%X" % labels[item[1]]
                    if isinstance(item, tuple) else item)
            raw = asm1(address, text)
            blob.extend(raw)
            listing.append((address, raw.hex().upper(), text))

        hook = asm1(HOOK, "e_b 0x%X" % CAVE)
        state = asm1(STATE_TARGET, "se_li r0,0x2")
        if len(hook) != 4 or len(state) != 2:
            raise RuntimeError("unexpected instruction width")
        if bytes(blob).count(b"\xFF\xFF\xFF\xFF"):
            raise RuntimeError("unexpected blank word inside cave")

        args = [sys.executable, VBFTOOL, "patch", SOURCE, "-o", OUTPUT,
                "--expect", "%#x=%s" % (HOOK, image[HOOK:HOOK + 4].hex()),
                "--set", "%#x=%s" % (HOOK, hook.hex()),
                "--expect", "%#x=%s" % (STATE_TARGET, image[STATE_TARGET:STATE_TARGET + 2].hex()),
                "--set", "%#x=%s" % (STATE_TARGET, state.hex()),
                "--expect", "%#x=%s" % (CAVE, (b"\xFF" * len(blob)).hex()),
                "--set", "%#x=%s" % (CAVE, bytes(blob).hex()),
                "--sum8-at", "0x13FFFE", "--sum8-start", "0x10000",
                "--sum8-end", "0x13FFFE", "--sum8-img-end", "0x140000"]
        subprocess.run(args, check=True)
        print("hook 0x%06X %s e_b 0x%X" % (HOOK, hook.hex().upper(), CAVE))
        for address, raw, text in listing:
            print("cave 0x%06X %-8s %s" % (address, raw, text))
        print("state 0x%06X %s se_li r0,0x2" %
              (STATE_TARGET, state.hex().upper()))
        print("sha256", hashlib.sha256(open(OUTPUT, "rb").read()).hexdigest())
    finally:
        project.close()


try:
    main()
except Exception:
    traceback.print_exc()
    sys.exit(1)
