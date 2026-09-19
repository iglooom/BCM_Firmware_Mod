import struct
EM = "/home/gl/Projects/ford/BCM/Research/work/sbl-upload/backup_C3FA0000_00000400_20260917T172423Z.bin"
DS = "/home/gl/Projects/ford/BCM/Research/work/sbl-upload/backup_C3F94000_00000040_20260917T172434Z.bin"
em = open(EM, "rb").read()
ds = open(DS, "rb").read()
EBASE = 0xC3FA0000
print("eMIOS %d bytes @0x%08X" % (len(em), EBASE))

def w(buf, base, addr):
    o = addr - base
    return struct.unpack_from(">I", buf, o)[0] if 0 <= o+4 <= len(buf) else None

# eMIOS global: MCR @0x000, GFLAG @0x004, OUDIS @0x008, UCDIS @0x00C
print("\n=== eMIOS global ===")
for off, nm in ((0x000,"MCR"),(0x004,"GFLAG"),(0x008,"OUDIS"),(0x00C,"UCDIS")):
    print("  +%03X %-6s = %08X" % (off, nm, w(em, EBASE, EBASE+off)))

# Unified channels: bank starts at 0x20, stride 0x20. Regs: A=+0, B=+4, CNT=+8, CTRL(SCR? actually CCR)=+0xC, STATUS(CSR)=+0x10
# On SPC560B eMIOS: UCn: A(0x00) B(0x04) CNT(0x08) C(control 0x0C) S(status 0x10) ALTA(0x14)
print("\n=== eMIOS unified channels (A / B / CNT / C-ctrl / S-status) ===")
print("  ch : chan-base    A        B        CNT      CCR(ctrl)  CSR(stat)  MODE  EDPOL OUT")
active = []
for ch in range(0, 24):
    cbase = EBASE + 0x20 + ch * 0x20
    A = w(em, EBASE, cbase+0x00); B = w(em, EBASE, cbase+0x04)
    CNT = w(em, EBASE, cbase+0x08); C = w(em, EBASE, cbase+0x0C); S = w(em, EBASE, cbase+0x10)
    if C is None: break
    mode = C & 0x7F               # MODE field (bits 0..6)
    edpol = (C >> 24) & 1         # EDPOL
    # output pin state often reflected in CSR/UCOUT or the control; also OU bit
    ucout = (S >> 0) & 1 if S is not None else 0
    tag = ""
    if mode != 0:   # mode != GPIO-disabled -> channel doing something
        tag = "  <== ACTIVE mode"
        active.append((ch, cbase, C, S, A, B))
    print("  %2d : 0x%08X %s %s %s %s %s   %02X    %d     %s%s" % (
        ch, cbase,
        "%08X"%A if A is not None else "----",
        "%08X"%B if B is not None else "----",
        "%08X"%CNT if CNT is not None else "----",
        "%08X"%C if C is not None else "----",
        "%08X"%S if S is not None else "----",
        mode, edpol, ucout, tag))

print("\n=== DSPI1 (0xC3F94000) ===")
DBASE = 0xC3F94000
for off, nm in ((0x00,"MCR"),(0x0C,"TCR"),(0x10,"CTAR0"),(0x2C,"SR"),(0x30,"RSER"),
                (0x34,"PUSHR"),(0x38,"POPR"),(0x14,"CTAR? "),(0x18,"x18"),(0x1c,"x1c"),
                (0x28,"x28")):
    v = w(ds, DBASE, DBASE+off)
    print("  +%03X %-6s = %s" % (off, nm, "%08X"%v if v is not None else "----"))
