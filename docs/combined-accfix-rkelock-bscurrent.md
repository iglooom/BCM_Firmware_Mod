# combined — acc-fix + rke-lock + bscurrent-ms in one image

The three shipped mailbox-injection mods in one APP VBF. They all hook the **same two**
generic FlexCAN TX packers, so they cannot coexist as separate hooks; the bodies are
**chained behind one hook pair** instead.

**Image:** `JV6T-14C094-AD` (`work/flash_merged.bin`, mem addr == file offset, SRAM
`0x40000000`). Ghidra baseline `ghidra_proj/BCM_C1MCA`.
**Every address is version-specific** — re-derive on any other BCM image (`../../AGENTS.md` §5).

**Artifact**

```
VBF    : work/combined-accfix-rkelock-bscurrent/JV6T-14C094-AD_accfix-rkelock-bscurrent.VBF
sha256   af8c6c5fc3ac364fa80df2b654653d7603654b8b153687848dfbdf632f2436a8
file_crc32 0xE5565135 ; internal sum8 0x7572 -> 0xD6F7
```

---

## 1. What is in it

| Mod | Feature | Detail |
|---|---|---|
| **acc-fix** | SWM cruise-button remap on HS `0x030` | `docs/acc-fix.md` |
| **rke-lock** | RKE lock with ignition ON, MS `0x3A` | `docs/rke-lock.md` |
| **bscurrent-ms** | battery current mirrored onto MS `0x280` d0/d1 | `docs/bscurrent-ms.md` |

All three are on-vehicle confirmed individually.

---

## 2. Structure — one hook pair, chained bodies

| Packer | Role | Hook | displaced OEM | mbreg | Cave |
|---|---|---|---|---|---|
| `FUN_000fc218` | single-frame TX | `0xFC2C2` → `e_b 0x117100` | `5C EA 00 00` | **r10** | `0x117100` (610 B) |
| `FUN_000fc2f6` | periodic walker | `0xFC440` → `e_b 0x117400` | `00 E7 B0 7D` | **r29** | `0x117400` (610 B) |

Both caves carry the identical chain (only the mailbox register and the displaced tail
differ), so either packer path handles every frame:

```c
save r0, r3, r4                       /* 16-byte frame */

if (mbreg == 0xFFFC0080)        /* HS CAN0 MB0  = 0x030  */  accfix_body();
else if (mbreg == 0xFFFC4090)   /* MS CAN1 MB1  = 0x3A   */  rke_body();
else if (mbreg == 0xFFFC00A0)   /* HS CAN0 MB2  = 0x150  */  bsc_capture();
else if (mbreg == 0xFFFC41F0)   /* MS CAN1 MB23 = 0x280  */  bsc_emit();

restore r0, r3, r4
replay displaced OEM store(s)
return
```

The four gates are mutually exclusive by construction (four distinct mailbox CS addresses),
and any other mailbox falls straight through to the tail untouched.

**Scratch map** — no overlaps, all inside the proven zero-reference band
`0x40010501..0x40013FA0` (`docs/scratch_ram.md`), zeroed by the reset ECC init:

| Address | Owner | Meaning |
|---|---|---|
| `0x40011000` | acc-fix | RES+/Set+ press latch (0 idle, 1 Res, 2 Plus) |
| `0x40011001` | rke-lock | press latch (fire once per press) |
| `0x40011002` | rke-lock | re-strobe suppress countdown (30 frames) |
| `0x40011010` | bscurrent | packed d0 = `UB<<7 \| value hi 6 bits` |
| `0x40011011` | bscurrent | packed d1 = value low 8 bits |

### Register budget — the one real constraint

The shared tail restores only **r0, r3, r4**. The standalone bscurrent cave used `r5` as a
temp for the UB shift; here it must not. The UB is therefore merged **through the scratch
byte**: store `UB<<7` first, then reload it into `r3` and OR the value bits in. Same result,
three registers. The verifier asserts no body writes anything outside r0/r3/r4.

---

## 3. Reuse of the proven bodies

The acc-fix and rke-lock instruction bodies are taken **verbatim** from
`work/rke-lock/build_caves.py` as recovered from git `c2eec39^` (the last commit before that
directory was deleted). They are on-vehicle proven and must not be re-derived.

Cave base addresses are deliberately kept at the original `0x117100` / `0x117400` so every
branch target inside the reused bodies stays valid.

`04_diff_proven.py` disassembles the reference and the combined cave at the same base and
compares them instruction by instruction:

```
shared [accfix][rke] region = [0..0x1C8)
117 instructions compared, identical except 4 branch retargets:
    +0xFE   e_b   0x1172c8  ->  e_b   0x11734a     (DONE moved past the bsc block)
    +0x10E  e_bne 0x1172c8  ->  e_bne 0x1172cc     (RKE gate miss -> BSC entry)  <- the chaining edit
    +0x188  e_b   0x1172c8  ->  e_b   0x11734a
    +0x1A2  e_beq 0x1172c8  ->  e_beq 0x11734a
acc-fix body bytes [0..0xFE) BIT-IDENTICAL to the proven build
```

Every retarget is forward, and they land on exactly two addresses: the relocated `DONE` and
the BSC entry (confirmed to begin with the gate load `e_lis r0,0xfffc`). No logic changed.

---

## 4. Build and verify

```bash
cd BCM/Research && . .venv/bin/activate
python3 work/combined-accfix-rkelock-bscurrent/01_build_caves.py   # assemble + round-trip
python3 work/combined-accfix-rkelock-bscurrent/02_build_vbf.py     # patch VBF + 3 integrity layers
python3 work/combined-accfix-rkelock-bscurrent/03_verify.py        # ALL checks (exit 0)
python3 work/combined-accfix-rkelock-bscurrent/04_diff_proven.py   # vs the proven bodies
```

`03_verify.py` — **ALL PASS**:

- both block CRC-16, file CRC-32, internal sum8
- **X1** four distinct gates, each selecting exactly one body; non-gated mailboxes reach no
  body and pass through byte-identical
- **X2** scratch cells do not overlap and are all inside the zero-ref band
- **X3a** acc-fix: Resume vs Set+ decision, latch holds across a mid-press PCM state flip,
  release re-arms
- **X3b** rke-lock: exactly one strobe per press, the BCM's native re-strobe de-executed
  inside the window, inert with ignition off, window expires
- **X3c** bscurrent: 1128 real `0x150` frames, 52 distinct values (−189.12 … +56.06 A),
  **0 mismatches** — simulated *while the acc-fix and RKE gates are exercised on the same
  dispatcher*, plus an explicit cross-feature state-interference check
- hooks and both caves re-disassemble from the **rebuilt image**; 4 `cmplw <mbreg>,r0` gates
  per cave; register discipline (nothing outside r0/r3/r4); displaced OEM replayed
- OEM diff = **6 clusters / 1236 B**: header `file_checksum`, 2 hooks, 2 caves, sum8

`04_diff_proven.py` — **ALL PASS** (see §3).

---

## 5. Risks and notes

- **Not yet run on an ECU as a combined image.** Each feature is individually vehicle-proven,
  and the combination is statically and behaviourally verified, but the merged image itself
  has not been flashed. Validate before trusting it.
- The `_UB` relocation for bscurrent (HS `0x150` d2 bit5 → MS `0x280` d0 bit7) was never
  exercised empirically — `_UB` is constant 0 in every capture. Structurally asserted only.
- This image is **OEM + these three mods**. It does not include `pwpck`, `pwmde`,
  `dipped-cutoff` or the RS/takeover work; those hook the same sites and would need to join
  the same chain.
- Flash the full VBF; treat UDS `7F 31 78` as responsePending and wait for the final positive
  response (aborting after erase can leave the module unusable).

---

## 6. Vehicle validation checklist

Run each feature's own test, then confirm they do not interfere:

1. BCM boots, no safe-mode/integrity fault, no new DTCs.
2. **acc-fix** — RES+ and LIM in every cruise/limiter state, including the post-cancel decay;
   one stable choice for a full held press, correct release.
3. **rke-lock** — fob lock with ignition ON: locks on the **first** click, single click only;
   normal behaviour with ignition off.
4. **bscurrent** — `candump -l can0,150:7FF` and `can1,280:7FF` simultaneously under a
   *varying* current (crank / heavy load); `0x280` d0/d1 track `0x150`; `0x280` d2..d7 and
   `0x281` unchanged vs a stock capture.
5. **Interference** — exercise cruise buttons and RKE lock while watching `0x280`: the
   mirrored value must keep updating and must not glitch.
6. Every other MS/HS frame byte-identical to a stock baseline capture.
