#!/usr/bin/env python3
"""Build the minimal JV6T-14C094-AD stage-1 output-hold diagnostic VBF.

Applies only guarded hooks and all-FF code-cave payloads from
``hold_blobs.json`` to the byte-exact OEM application, then repairs the
internal sum8, every block CRC-16 and the file CRC-32 in that order.
"""
import hashlib
import json
import os
import re
import shutil
import struct
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HERE = os.path.dirname(__file__)
SRC = os.path.join(ROOT, "JV6T-14C094-AD.VBF")
BLOBS = os.path.join(HERE, "hold_blobs.json")
OUT = os.path.join(HERE, "JV6T-14C094-AD_takeover-pseudo-rs-final.VBF")
INFO = os.path.join(HERE, "build_info.json")
BACKUPS = os.path.join(ROOT, "work", "backups")
SRC_SHA256 = "1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d"
APP_BASE = 0x10020
SUM8_AT = 0x13FFFE


def require(condition, message):
    """Fail closed even when Python is run with optimization enabled."""
    if not condition:
        raise AssertionError(message)


def crc16(data):
    value = 0xFFFF
    for byte in data:
        value ^= byte << 8
        for _ in range(8):
            value = (((value << 1) ^ 0x1021) & 0xFFFF
                     if value & 0x8000 else (value << 1) & 0xFFFF)
    return value


def header_end(data):
    start = data.find(b"header")
    require(start >= 0, "VBF header marker missing")
    pos = data.find(b"{", start)
    require(pos >= 0, "VBF header opening brace missing")
    depth = 0
    while pos < len(data):
        if data[pos] == 0x7B:
            depth += 1
        elif data[pos] == 0x7D:
            depth -= 1
            if depth == 0:
                return pos + 1
        pos += 1
    raise AssertionError("unterminated VBF header")


def parse(path):
    data = bytearray(open(path, "rb").read())
    offset = header_end(data)
    while data[offset] in (0x0D, 0x0A, 0x20, 0x09):
        offset += 1
    data_start = offset
    blocks = []
    while offset + 8 <= len(data):
        start, length = struct.unpack(">II", data[offset:offset + 8])
        if length == 0 or offset + 8 + length + 2 > len(data):
            break
        blocks.append({"start": start, "dataoff": offset + 8,
                       "length": length, "crcoff": offset + 8 + length})
        offset += 8 + length + 2
    require(bool(blocks), "no VBF blocks parsed")
    require(offset == len(data), "unparsed bytes after final VBF block")
    return data, data_start, blocks


def main():
    manifest = json.load(open(BLOBS))
    require(manifest["target"] == "JV6T-14C094-AD", "wrong patch-manifest target")
    source = open(SRC, "rb").read()
    source_sha = hashlib.sha256(source).hexdigest()
    require(source_sha == SRC_SHA256, "unexpected OEM source VBF: %s" % source_sha)

    os.makedirs(BACKUPS, exist_ok=True)
    backup = os.path.join(BACKUPS, os.path.basename(SRC) + ".orig_" + source_sha[:12])
    if not os.path.exists(backup):
        shutil.copy2(SRC, backup)

    data, data_start, blocks = parse(SRC)
    app = [block for block in blocks if block["start"] == APP_BASE]
    rchw = [block for block in blocks if block["start"] == 0x10000]
    require(len(app) == len(rchw) == 1, "unexpected application/RCHW block count")
    app = app[0]
    rchw = rchw[0]

    def file_offset(address, length=1):
        require(APP_BASE <= address, "address 0x%X below application block" % address)
        require(address + length <= APP_BASE + app["length"],
                "edit 0x%X+0x%X outside application block" % (address, length))
        return app["dataoff"] + address - APP_BASE

    edits = []
    spans = []
    for name, item in manifest["blobs"].items():
        cave_address = item["cave_addr"]
        cave = bytes(item["cave"])
        require(len(cave) == item["cave_len"], "%s cave-length mismatch" % name)
        spans.append((cave_address, cave_address + len(cave), name))
        offset = file_offset(cave_address, len(cave))
        original = bytes(data[offset:offset + len(cave)])
        require(original == b"\xFF" * len(cave),
                "%s cave guard failed at 0x%X (%d non-FF bytes)" % (
                    name, cave_address, sum(byte != 0xFF for byte in original)))
        data[offset:offset + len(cave)] = cave
        edits.append({"name": name + "_cave", "address": cave_address,
                      "length": len(cave), "before": original.hex(),
                      "after": cave.hex()})

        if "hook_addr" in item:
            hook_address = item["hook_addr"]
            hook = bytes(item["hook"])
            expected = bytes(item["oem_hook"])
            require(len(hook) == len(expected) == 4, "%s hook length is not 4" % name)
            offset = file_offset(hook_address, 4)
            original = bytes(data[offset:offset + 4])
            require(original == expected,
                    "%s hook guard failed at 0x%X: %s != %s" % (
                        name, hook_address, original.hex(), expected.hex()))
            data[offset:offset + 4] = hook
            edits.append({"name": name + "_hook", "address": hook_address,
                          "length": 4, "before": original.hex(),
                          "after": hook.hex()})

    for item in manifest.get("direct_edits", []):
        address = item["address"]
        expected = bytes(item["expected"])
        replacement = bytes(item["data"])
        require(len(expected) == len(replacement) > 0,
                "%s direct-edit length mismatch" % item["name"])
        offset = file_offset(address, len(expected))
        original = bytes(data[offset:offset + len(expected)])
        require(original == expected,
                "%s direct-edit guard failed at 0x%X: %s != %s" % (
                    item["name"], address, original.hex(), expected.hex()))
        data[offset:offset + len(replacement)] = replacement
        edits.append({"name": item["name"], "address": address,
                      "length": len(replacement), "before": original.hex(),
                      "after": replacement.hex()})

    spans.sort()
    for (_start0, end0, name0), (start1, _end1, name1) in zip(spans, spans[1:]):
        require(end0 <= start1, "cave overlap: %s/%s" % (name0, name1))

    # Build the exact memory image covered by the internal application checksum.
    flat = bytearray(b"\xFF" * (0x140000 - 0x10000))
    flat[:rchw["length"]] = data[rchw["dataoff"]:rchw["dataoff"] + rchw["length"]]
    flat[0x20:0x20 + app["length"]] = data[app["dataoff"]:app["dataoff"] + app["length"]]
    sum_offset = file_offset(SUM8_AT, 2)
    old_sum = struct.unpack_from(">H", data, sum_offset)[0]
    new_sum = sum(flat[:SUM8_AT - 0x10000]) & 0xFFFF
    struct.pack_into(">H", data, sum_offset, new_sum)

    crc16_values = []
    for block in blocks:
        value = crc16(bytes(data[block["dataoff"]:block["dataoff"] + block["length"]]))
        struct.pack_into(">H", data, block["crcoff"], value)
        crc16_values.append({"start": block["start"], "length": block["length"],
                             "crc16": value})

    match = re.search(rb"file_checksum\s*=\s*0x([0-9A-Fa-f]+)", bytes(data[:data_start]))
    if match is None:
        raise AssertionError("file_checksum field missing")
    file_crc = zlib.crc32(bytes(data[data_start:])) & 0xFFFFFFFF
    width = len(match.group(1))
    data[match.start(1):match.end(1)] = ("%0*X" % (width, file_crc)).encode()

    with open(OUT, "wb") as handle:
        handle.write(data)
    output_sha = hashlib.sha256(bytes(data)).hexdigest()
    build_info = {
        "target": manifest["target"], "source": SRC,
        "source_sha256": source_sha, "vbf": OUT, "sha256": output_sha,
        "sum8_address": SUM8_AT, "sum8_old": old_sum, "sum8": new_sum,
        "file_crc32": file_crc, "crc16": crc16_values, "edits": edits,
        "scratch_start": manifest["scratch_start"],
        "scratch_end": manifest["scratch_end"],
    }
    with open(INFO, "w") as handle:
        json.dump(build_info, handle, indent=1)

    print("source sha256", source_sha)
    print("edits", len(edits))
    print("sum8 0x%04X -> 0x%04X" % (old_sum, new_sum))
    print("file crc32 0x%08X" % file_crc)
    print("WROTE", OUT)
    print("sha256", output_sha)


if __name__ == "__main__":
    main()
