import struct, os
ROOT = "/home/gl/Projects/ford/BCM/Research"
merged = open(os.path.join(ROOT, "work/flash_merged.bin"), "rb").read()

def show(name, off, n=4):
    print("%-28s file 0x%06X : %s" % (name, off, " ".join("%02X" % merged[off + i] for i in range(n))))

# hook sites (file offset == mem addr in merged app region)
show("HOOK1 0xFC2C2", 0xFC2C2)
show("HOOK2 0xFC440", 0xFC440)
# acc-fix caves
show("CAVE1 0x117100", 0x117100, 16)
show("CAVE2 0x117300", 0x117300, 16)
print("merged size:", len(merged))

# Now the OEM VBF app block, to recover true OEM bytes at those sites
def hdr_end(d):
    i = d.find(b'header'); depth = 0; j = d.find(b'{', i)
    while j < len(d):
        if d[j] == 0x7b: depth += 1
        elif d[j] == 0x7d:
            depth -= 1
            if depth == 0: return j + 1
        j += 1

d = open(os.path.join(ROOT, "JV6T-14C094-AD.VBF"), "rb").read()
he = hdr_end(d); off = he
while d[off] in (0x0d, 0x0a, 0x20, 0x09): off += 1
p = off; blocks = []
while p + 8 <= len(d):
    s, l = struct.unpack('>II', d[p:p + 8])
    if l == 0 or p + 8 + l + 2 > len(d): break
    blocks.append((s, p + 8, l)); p = p + 8 + l + 2
print("\nOEM VBF blocks (start,len):", [(hex(s), l) for s, l, in [(b[0], b[2]) for b in blocks]])
app = [b for b in blocks if b[0] == 0x10020][0]
def oem(mem, n=4):
    fo = app[1] + (mem - 0x10020)
    return " ".join("%02X" % d[fo + i] for i in range(n))
print("OEM VBF HOOK1 0xFC2C2 :", oem(0xFC2C2))
print("OEM VBF HOOK2 0xFC440 :", oem(0xFC440))
print("OEM VBF CAVE1 0x117100:", oem(0x117100, 16))
print("OEM VBF CAVE2 0x117300:", oem(0x117300, 16))
