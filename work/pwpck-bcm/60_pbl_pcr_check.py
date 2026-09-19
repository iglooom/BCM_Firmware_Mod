import struct
CF = "/home/gl/Projects/ford/BCM/Research/backups/owner-backup-20260911T090300Z/cflash.bin"
img = open(CF, "rb").read()

GPDO_6B = 0xC3F90600 + 0x6B
PCR_6B = 0xC3F90000 + 0x6B * 2   # SIUL PCR: base + pad*2
print("pad 0x6B (PG11):  GPDO 0x%08X   PCR 0x%08X" % (GPDO_6B, PCR_6B))

# Does the PBL configure PCR for pad 0x6B as output? Search PBL (below 0xC000) for a store to
# PCR_6B (0xC3F900D6) i.e. e_lis rX,0xc3f9 + add16i 0xd6 + sth.  add16i imm for 0xd6 = 0x00D6.
# Search for the add16i immediate 0x00D6 following an e_lis 0xc3f9 within the PBL.
def find_reg_writes(off_lo, off_hi):
    hits = []
    i = off_lo
    while i < off_hi - 8:
        # e_lis rX,0xc3f9 : 70 x8 E3 F9 ; next add16i rY,rX,imm : 1C .. imm16
        if img[i] in (0x70,) and img[i+2:i+4] == b"\xE3\xF9":
            # next instr add16i
            j = i + 4
            if img[j] == 0x1C:
                imm = struct.unpack_from(">h", img, j+2)[0]
                target = (0xC3F9 << 16) + (imm & 0xFFFF)
                hits.append((i, target & 0xFFFFFFFF))
        i += 2
    return hits

print("\n=== PBL SIUL targets (pad-relevant) ===")
for site, tgt in find_reg_writes(0x0, 0xC000):
    off = tgt - 0xC3F90000
    if 0x0600 <= off < 0x0700:      # GPDO byte pads
        print("  @0x%06X  GPDO pad 0x%02X" % (site, off - 0x600))
    elif 0x0040 <= off < 0x0300 and off % 2 == 0:  # PCR halfwords
        print("  @0x%06X  PCR  pad 0x%02X" % (site, (off - 0x40) // 2))
