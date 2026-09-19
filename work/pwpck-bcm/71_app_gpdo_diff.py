import sys, time, struct, socket
sys.path.insert(0, "work/bench")
from peeklib import Peeker

# High-state pads from SBL dump
HIGH = [0x05,0x07,0x12,0x26,0x28,0x3C,0x3E,0x3F,0x4D,0x6B,0x85,0x90,0x91]
def portname(pad): return "P%s%-2d" % ("ABCDEFGHIJKLMNOP"[pad//16], pad%16)

with Peeker() as p:
    p.wake()
    # liveness
    v = p.read32(0x000DE278)
    print("peek liveness 0xDE278 = %08X (%s)" % (v, "OK" if v == 0x70E8E000 else "??"))
    print("\n=== APP-running GPDO for the 13 SBL-high pads ===")
    print("(GPDO read as the byte at 0xC3F90600+pad; read32 word-aligned, extract byte)")
    for pad in HIGH:
        addr = 0xC3F90600 + pad
        word_addr = addr & ~3
        try:
            w = p.read32(word_addr)
        except Exception as e:
            print("  pad 0x%02X %s : read err %s" % (pad, portname(pad), e)); continue
        # byte within the word (big-endian): byte index = addr & 3
        b = (w >> (8 * (3 - (addr & 3)))) & 0xFF
        state = "HIGH" if (b & 1) else "LOW "
        flag = "  <-- DROPPED (SBL high -> app low)" if not (b & 1) else ""
        print("  pad 0x%02X %s  GPDO=%02X  %s%s" % (pad, portname(pad), b, state, flag))
