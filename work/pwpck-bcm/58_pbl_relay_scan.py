import struct
CF = "/home/gl/Projects/ford/BCM/Research/backups/owner-backup-20260911T090300Z/cflash.bin"
img = open(CF, "rb").read()
print("cflash.bin size 0x%X" % len(img))

# PBL region: below 0xC000 (per AGENTS.md). Scan there for peripheral-base builders.
# eMIOS base 0xC3FA0000 ; GPDO 0xC3F90600 ; SIUL PCR 0xC3F90000 ; DSPI 0xC3F94000
# built via e_lis rX,0xC3FA (70 x8 E3 FA) / add2is (73 x0 93 FA etc). Also raw literal pools.
def scan(region_lo, region_hi, label):
    print("\n=== %s 0x%06X..0x%06X ===" % (label, region_lo, region_hi))
    # e_lis Rx,0xC3FA : 70 x8 E3 FA   ; e_lis Rx,0xC3F9 : 70 x8 E3 F9
    # add2is Rx,-0x3c06 (0xC3FA base high via add2is) tail 93 FA ; -0x3c07 -> 93 F9
    pats = {
        b"\xE3\xFA": "e_lis ..,0xC3FA (eMIOS)",
        b"\x93\xFA": "add2is ..,0xC3FA (eMIOS)",
        b"\xE3\xF9": "e_lis ..,0xC3F9 (SIUL/DSPI)",
        b"\x93\xF9": "add2is ..,0xC3F9 (SIUL/DSPI)",
    }
    for tail, desc in pats.items():
        i = region_lo
        hits = []
        while i < region_hi - 4:
            # e_lis form: byte0==0x70, bytes[2:4]==tail ; add2is form: byte0==0x73, bytes[2:4]==tail
            if img[i] in (0x70, 0x73) and img[i+2:i+4] == tail:
                hits.append(i)
            i += 2
        print("  %-30s : %d hits %s" % (desc, len(hits), [hex(x) for x in hits[:12]]))
    # raw literal pools of the bases
    for const, nm in ((0xC3FA0000, "eMIOS base"), (0xC3F90600, "GPDO base"),
                      (0xC3F90000, "SIUL base"), (0xC3F94000, "DSPI1 base"),
                      (0xC3F90040, "PCR base")):
        b = struct.pack(">I", const); i = img.find(b, region_lo); pl = []
        while i != -1 and i < region_hi:
            pl.append(i); i = img.find(b, i + 1)
        if pl: print("  literal %-12s 0x%08X : %s" % (nm, const, [hex(x) for x in pl[:8]]))

scan(0x0, 0xC000, "PBL (below 0xC000)")
scan(0xC000, 0x10000, "gap 0xC000..0x10000")
