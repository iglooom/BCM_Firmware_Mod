import struct
BIN = "/home/gl/Projects/ford/BCM/Research/work/sbl-upload/backup_C3F90040_00000840_20260917T170950Z.bin"
d = open(BIN, "rb").read()
START = 0xC3F90040
print("captured %d bytes from 0x%08X (SBL/high state)" % (len(d), START))

def at(addr):  # return byte at absolute peripheral addr
    off = addr - START
    return d[off] if 0 <= off < len(d) else None

def portname(pad):
    return "P%s%-2d" % ("ABCDEFGHIJKLMNOP"[pad // 16], pad % 16)

# GPDO block 0xC3F90600.. (1 byte per pad, bit0 = output level)
print("\n=== PADS DRIVEN HIGH in SBL state (GPDO bit0 = 1) ===")
high = []
for pad in range(0, 0x98):
    v = at(0xC3F90600 + pad)
    if v is not None and (v & 1):
        pcr = struct.unpack(">H", d[(0xC3F90040 + pad*2) - START: (0xC3F90040 + pad*2) - START + 2])[0] if (0xC3F90040+pad*2-START+2) <= len(d) else None
        high.append((pad, v, pcr))
for pad, v, pcr in high:
    tag = "  <== PBL trio" if pad in (0x6B, 0x91, 0x85) else ("  (pin124/PCM-ign)" if pad == 0x7C else "")
    print("  pad 0x%02X %s GPDO=%02X PCR=%s%s" % (pad, portname(pad), v, ("%04X"%pcr) if pcr is not None else "--", tag))

# PCR summary for the trio + neighbors: is the pad configured as OUTPUT? (OBE bit = PCR bit9 on SPC560)
print("\n=== PCR (config) for trio + PCM-ign pad ===")
for pad in (0x6B, 0x85, 0x91, 0x7C, 0x22, 0x3E):
    o = (0xC3F90040 + pad*2) - START
    if 0 <= o+2 <= len(d):
        pcr = struct.unpack(">H", d[o:o+2])[0]
        obe = (pcr >> 9) & 1   # output buffer enable
        ibe = (pcr >> 8) & 1   # input buffer enable
        src = (pcr >> 10) & 3  # SSS/pad source (0=GPIO)
        gpdo = at(0xC3F90600 + pad)
        print("  pad 0x%02X %s PCR=%04X (OBE=%d IBE=%d SRC=%d) GPDO=%02X" %
              (pad, portname(pad), pcr, obe, ibe, src, gpdo if gpdo is not None else 0))
