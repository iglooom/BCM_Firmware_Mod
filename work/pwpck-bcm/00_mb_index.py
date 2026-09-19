import struct, os
ROOT = "/home/gl/Projects/ford/BCM/Research"
img = open(os.path.join(ROOT, "work/flash_merged.bin"), "rb").read()

def u32(a):
    return struct.unpack_from(">I", img, a)[0]

def parse(name, start, stop):
    print("\n== %s @0x%06X ==" % (name, start))
    a = start
    idx = 0
    while a < stop:
        w0 = u32(a); w1 = u32(a + 4); w2 = u32(a + 8)
        if (w0 & 0x3FFFF) == 0 and 0 < (w0 >> 18) <= 0x7FF:
            idv = w0 >> 18
            flag = (w1 >> 24) & 0xFF
            dirn = "RX" if flag == 0x04 else ("TX" if flag == 0x08 else "?%02X" % flag)
            cs = 0xFFFC0000 + 0x80 + idx * 0x10
            mark = "  <== 0x150" if idv == 0x150 else ("  <== 0x030" if idv == 0x030 else "")
            print("  idx=%2d @0x%06X: id=0x%03X [%s] CS=0x%08X d0@0x%08X d2@0x%08X%s"
                  % (idx, a, idv, dirn, cs, cs + 8, cs + 0x0A, mark))
            a += 12; idx += 1
        else:
            break

parse("HS-CAN", 0x146530, 0x146900)
parse("MS-CAN", 0x146950, 0x146C50)
