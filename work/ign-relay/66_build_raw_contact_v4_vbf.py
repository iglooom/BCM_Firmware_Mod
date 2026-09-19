#!/usr/bin/env python3
"""Build V4: proven output holds plus bounded raw key-contact injection."""
import hashlib
import json
import os
import subprocess
import sys

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "ign-relay")
SOURCE = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
OUTPUT = os.path.join(HERE, "JV6T-14C094-AD_ignoff-hold-v4.VBF")
INFO = os.path.join(HERE, "build_info_raw_contact_v4.json")
VBFTOOL = os.path.expanduser(
    "~/.hermes/skills/software-development/vbf-firmware-container/scripts/vbftool.py")
SOURCE_SHA = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    if sha(SOURCE) != SOURCE_SHA:
        raise SystemExit("source hash mismatch")
    peek = json.load(open(os.path.join(ROOT, "work", "peek", "peek_blobs.json")))
    poke = json.load(open(os.path.join(ROOT, "work", "rs-trigger", "rs_blobs.json")))
    hold = json.load(open(os.path.join(HERE, "hold_outputs_blobs.json")))
    contact = json.load(open(os.path.join(HERE, "raw_contact_v4_blobs.json")))

    peek_cave = bytearray(peek["cave"])
    off = poke["peek_tail_addr"] - peek["cave_addr"]
    old, new = bytes(poke["peek_tail_old"]), bytes(poke["peek_tail_new"])
    if bytes(peek_cave[off:off + len(old)]) != old:
        raise SystemExit("peek chain guard")
    peek_cave[off:off + len(new)] = new

    edits = [
        ("peek hook", peek["hook_addr"], bytes(peek["oem_hook_bytes"]), bytes(peek["hook"])),
        ("peek+chain cave", peek["cave_addr"], b"\xFF" * len(peek_cave), bytes(peek_cave)),
        ("poke cave", poke["cave_addr"], b"\xFF" * len(poke["cave"]), bytes(poke["cave"])),
    ]
    for name in ("latch", "pcm"):
        blob = hold["hooks"][name]
        edits += [(name + " hook", blob["hook_addr"], bytes(blob["oem_hook"]), bytes(blob["hook"])),
                  (name + " cave", blob["cave_addr"], b"\xFF" * len(blob["cave"]), bytes(blob["cave"]))]
    edits += [("raw-contact hook", contact["hook_addr"], bytes(contact["oem_hook"]), bytes(contact["hook"])),
              ("raw-contact cave", contact["cave_addr"], b"\xFF" * len(contact["cave"]), bytes(contact["cave"]))]

    spans = sorted((addr, addr + len(new_bytes), name)
                   for name, addr, _old, new_bytes in edits)
    for (_start0, end0, name0), (start1, _end1, name1) in zip(spans, spans[1:]):
        if end0 > start1:
            raise SystemExit("overlap %s/%s" % (name0, name1))

    cmd = [sys.executable, VBFTOOL, "patch", SOURCE, "-o", OUTPUT,
           "--sum8-at", "0x13FFFE", "--sum8-start", "0x10000",
           "--sum8-end", "0x13FFFE", "--sum8-img-end", "0x140000"]
    for name, addr, old_bytes, new_bytes in edits:
        print("%-20s 0x%06X %4dB" % (name, addr, len(new_bytes)))
        cmd += ["--expect", "0x%X=%s" % (addr, old_bytes.hex()),
                "--set", "0x%X=%s" % (addr, new_bytes.hex())]
    proc = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)
    print(proc.stdout, end="")
    if proc.stderr:
        print(proc.stderr, file=sys.stderr, end="")
    if proc.returncode:
        raise SystemExit(proc.returncode)

    info = {"source": SOURCE, "source_sha256": SOURCE_SHA,
            "vbf": OUTPUT, "sha256": sha(OUTPUT), "target": contact["target"],
            "magic": contact["magic"], "contact_mask": contact["contact_mask"],
            "press_ticks": contact["press_ticks"],
            "raw_input_word": contact["raw_input_word"],
            "debounced_contacts": contact["debounced_contacts"],
            "edits": [{"name": name, "address": addr, "length": len(new_bytes),
                       "old_sha256": hashlib.sha256(old_bytes).hexdigest(),
                       "new_sha256": hashlib.sha256(new_bytes).hexdigest()}
                      for name, addr, old_bytes, new_bytes in edits]}
    with open(INFO, "w") as fh:
        json.dump(info, fh, indent=1)
    print("WROTE", OUTPUT)
    print("sha256", info["sha256"])
    print("metadata", INFO)


if __name__ == "__main__":
    main()
