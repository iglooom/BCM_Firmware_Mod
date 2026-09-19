import re
P="/home/gl/Projects/ford/BCM/Research/hscan_holdpcm_rkestop3.log"
LINE=re.compile(r"\((\d+\.\d+)\)\s+\S+\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")
rows=[]
for ln in open(P):
    m=LINE.match(ln)
    if m: rows.append((float(m.group(1)),m.group(2).upper(),bytes.fromhex(m.group(3))))
t0=rows[0][0]
c8=[(t-t0,d) for t,c,d in rows if c=="0C8" and len(d)==8]
# running sample (early) vs stopped sample (very end)
run=c8[50][1]; stop=c8[-1][1]
print("running @t+%.2f = %s"%(c8[50][0],run.hex()))
print("stopped @t+%.2f = %s"%(c8[-1][0],stop.hex()))
# find 5-bit fields (LSB and Motorola) that read 7 in running and 1 in stopped
def bits_le(d):  # bit i = byte(i//8) bit(i%8) LSB-first
    return [ (d[i//8]>>(i%8))&1 for i in range(64)]
def field_le(d,start,ln):
    v=0
    for k in range(ln): v |= bits_le(d)[start+k]<<k
    return v
print("\n=== scan LSB-numbered 5-bit fields: running==7 & stopped==1 ===")
for start in range(0,60):
    r=field_le(run,start,5); s=field_le(stop,start,5)
    if r==7 and s==1:
        print("  LSB start bit %d (byte %d bit %d): run=%d stop=%d"%(start,start//8,start%8,r,s))
# Motorola @0+: DBC start 47 means byte5 bit7 downward
def field_moto(d,startbit,ln):
    # startbit is DBC sawtooth; msb first counting down
    v=0
    b=startbit
    for _ in range(ln):
        byte=b//8; bit=b%8
        v=(v<<1)|((d[byte]>>bit)&1)
        # move to next lower bit (Motorola)
        if bit==0: b=b+8-1  # wrap to next byte's bit7? standard sawtooth
        else: b=b-1
    return v
print("\n=== try DBC Motorola 47|5 directly ===")
for sb in (47,):
    print("  moto %d|5: run=%d stop=%d"%(sb,field_moto(run,sb,5),field_moto(stop,sb,5)))
# Also just show per-byte nibbles for eyeball
print("\n=== byte-by-byte run vs stop ===")
for i in range(8):
    print("  byte%d: run=%02X (%08s)  stop=%02X (%08s)"%(i,run[i],format(run[i],'08b'),stop[i],format(stop[i],'08b')))
# full sequence of the field near the stop, once identified: print byte5 low bits and byte0
print("\n=== 0x0C8 change log full capture (byte that holds field) ===")
prev=None
for rel,d in c8:
    key=d.hex()
    if key!=prev:
        # show candidate decodings
        print("  t+%.3f %s"%(rel,d.hex()))
        prev=key
