# bscurrent-ms — transmit battery current on MS-CAN

**Goal:** make the BCM transmit battery current on the MS-CAN bus.
Stock, it exists only on HS-CAN `0x150` and nowhere on MS-CAN.

**Method:** the BCM is the sender of both buses' frames, so no gateway work is needed —
a TX-mailbox cave copies the value from the HS `0x150` mailbox into two **structurally
unbacked** bytes of an existing MS-CAN BCM frame, `0x280`.
Same injection technique as the shipped `acc-fix` / `rke-lock` / `pwpck` mods.

**Image:** `JV6T-14C094-AD` merged app (`work/flash_merged.bin`, mem addr == file offset,
SRAM `0x40000000`). Ghidra baseline `ghidra_proj/BCM_C1MCA`.
**Every address below is version-specific — re-derive on any other BCM image**
(`../../AGENTS.md` §5 is the porting procedure).

**Consumers:** the IPC is the only module that receives `0x280`. The consumer-side
contract (decode formula, bit layout, traps, and the IPC integration plan) lives in
`/home/gl/Projects/ford/IPC/RE/config/IPC_MSCAN_BATTERY_CURRENT.md` — update it if the
carrier or layout ever changes.

**Artifact**

```
VBF    : work/bscurrent-ms/JV6T-14C094-AD_bscurrent-ms.VBF
sha256   85764fb9f86ffe73ece1c4b2e612b745e9ecc37ccb4eb715a70e41f4a353a5e5
file_crc32 0x9CDD6DCD ; internal sum8 0x7572 -> 0x8D05
```

---

## 1. The signal

| | HS source (stock) | MS destination (this mod) |
|---|---|---|
| frame | `0x150`, 20 ms | `0x280`, 200 ms |
| battery current | `5\|14@0+ (0.0625,-512)` A → d0 bits 5..0 + all of d1 | **d0 bits 5..0 + all of d1** (same) |
| current validity bit | d2 bit 5 (`0x20`) | **relocated to d0 bit 7** |
| range | −512 … +511.9375 A | identical |

Only **two** bytes are available (see §2), and the value needs 14 bits, so the UB rides in
the spare top bit of d0 rather than costing a third byte:

```
MS 0x280 d0 = UB<<7 | (HS d0 & 0x3F)     d1 = HS d1
```

Decoder for the new MS frame:

```python
cur_A = (((d0 & 0x3F) << 8) | d1) * 0.0625 - 512   # battery current
ub    = d0 >> 7                                    # validity bit
```

The 14 value bits are copied bit-for-bit, so factor/offset/byte-order are unchanged.

### Why `0x280` d0/d1 — and why the obvious tests are not enough

A byte being absent from the CAN database and constant `0x00` in captures does **not**
mean it is free. The first candidate, `0x215` d0–d3, passed both of those tests and was
**wrong**: those bytes are the side-parking-sensor payload, blank only because this car has
no side sensors. A retrofit would populate them and collide.

The criterion that actually works is **frame-image backing**. Each TX descriptor carries a
`present_mask` and a RAM frame image that backs only the present bytes. A byte with no
image byte is one the firmware has **no storage for and therefore can never populate** —
structural proof from the firmware, not an inference from an empty capture.

```
0x215 present_mask = 0xFF  -> all 8 bytes backed, incl. d0..d3
                              => firmware models them => reserved option slot => REJECT
0x280 present_mask = 0xFC  -> d0, d1 NOT backed
                              => no storage, no descriptor, no possible writer => SAFE
```

`present_mask` is LSB-first (bit *i* = d*i*); this is confirmed against every descriptor's
own `bytes` map (43/43 agree). The criterion was validated by **retro-checking that it
rejects `0x215`** — it reproduces the known-correct answer that the database and capture
tests got wrong.

Note the off-by-one trap: the MS CSV `byte` column is **1-based**. The urea-level signal at
"byte 4" is **d3**, not d4. Proven against frames whose bytes actually vary (`0x220`
bytes 1–4 → d0–d3 vary; `0x215` byte 5 → d4 varies).

Survivors of the full scan of all 49 MS TX mailboxes (unbacked **and** undocumented **and**
constant): `0x281` d0–d4, `0x3A0` d2–d6, `0x280` d0–d1. `0x280` is chosen because `0x281`
is entirely undocumented (no CSV row at all — unknown purpose, so unknown risk) and `0x3A0`
is the ignition switch position, a safety-relevant frame consumed by four modules (DSM, GPSM,
IPC, VSCM) where a malformed byte has the widest blast radius. `0x280` is received by
**IPC only** and carries one AdBlue signal.

Cycle time 200 ms vs the HS frame's 20 ms — the MS copy is a 10× decimated sample, fine for
a battery-current reading, and costs **no extra bus load** since the frame is already sent.

---

## 2. Addresses, re-derived from this image

`work/bscurrent-ms/00_recon.py` derives every one of these from `flash_merged.bin`, with
**two independent methods per mailbox index** (position in the controller's 12-byte
acceptance-filter list, and the mailbox-index byte of the TX descriptor record) — both agree.

| | HS `0x150` (source) | MS `0x280` (destination) |
|---|---|---|
| net | CAN0, base `0xFFFC0000`, 500 kbps | CAN1, base `0xFFFC4000`, 125 kbps |
| filter list | `0x146530` pos **2** | `0x146950` pos **23** |
| **MB_CS** | **`0xFFFC00A0`** | **`0xFFFC41F0`** |
| payload used | d0/d1/d2 `0xFFFC00A8/A9/AA` | d0/d1 `0xFFFC41F8/F9` |
| frame image | `0x4000078D`, present `0xFF` | `0x40000D1F`, present **`0xFC`** |
| post-TX AND masks d0..d2 | `0x7F 0xFF` **`0xCF`** | — (d0/d1 unbacked) |

The MS controller uses **all 64** hardware mailboxes (49 TX, 15 RX), so claiming a whole new
CAN ID is not possible without filter-table surgery — hence the free-byte approach.

**Read the source at the MAILBOX, not at the frame image.** The `0x150` image's post-TX
AND mask for d2 is `0xCF`, which clears **bit 5 — exactly the current validity bit** —
immediately after every transmit (`VOL_tx_pack_single`'s trailing `*img &= desc[k]` loop,
`docs/rke-lock.md` §3). The image therefore reads UB=0 most of the time; the mailbox holds
the exact bytes about to go on the wire.

**Scratch RAM:** `0x40011010..0x40011011` (2 bytes) — inside the proven zero-reference band
`0x40010501..0x40013FA0` (`docs/scratch_ram.md`), within the reset ECC/zero-init range so it
powers up 0, above the stack and outside any resolved SDA access. Deliberately clear of
`acc-fix`/`rke-lock` (`0x40011000..02`) and `pwpck`/`pwmde` (`0x40011060..62`).

---

## 3. The mod — two packer hooks, two caves

Both generic FlexCAN TX packers are hooked, exactly as the shipped mods do, because either
can pack a given mailbox:

| Packer | Role | Hook | displaced OEM | mbreg | Cave |
|---|---|---|---|---|---|
| `FUN_000fc218` | single-frame TX | `0xFC2C2` → `e_b 0x118000` | `5C EA 00 00` (`e_sth r7,0x0(r10)`) | **r10** | `0x118000` (166 B) |
| `FUN_000fc2f6` | periodic walker | `0xFC440` → `e_b 0x118200` | `00 E7 B0 7D` (`se_extzh r7` + `se_sth r7,0x0(r29)`) | **r29** | `0x118200` (166 B) |

Caves sit in the app block's `0xFF` padding (the run `0x1170F3..0x13FFFE`), so they are
covered by the internal `sum8`. Hooks are guarded against the expected OEM bytes at build
time; a version mismatch aborts the build.

Cave logic (both caves identical except the mbreg and the displaced tail):

```c
if (mbreg == 0xFFFC00A0) {              /* HS 0x150 packed: CAPTURE + REPACK */
    scratch[0] = (mb[0x8] & 0x3F) | ((mb[0xA] & 0x20) << 2);  /* val hi | UB<<7 */
    scratch[1] =  mb[0x9];                                    /* val lo */
} else if (mbreg == 0xFFFC41F0) {       /* MS 0x280 packed: EMIT */
    mb[0x8] = scratch[0];
    mb[0x9] = scratch[1];
}
/* every other mailbox: untouched */
replay displaced OEM store(s); return;
```

`r0`, `r3`, `r4`, `r5` are saved/restored in a 32-byte stack frame. `cr0` is clobbered by
the two `cmplw` gates, but both return targets (`0xFC2C6`, `0xFC444`) are `e_lwz`, not
`cr0`-dependent branches — the same reasoning the shipped caves rely on. PPC `r0` is never
used as a load/store **base** register (it reads literal 0); addresses live in r3/r4.

Ordering: the HS frame repeats every 20 ms and the MS frame every 200 ms, so the emit side
always finds a sample at most 20 ms old. Before the first `0x150` transmit after a reset the
scratch is 0 → MS `0x280` d0/d1 = 0, decoding as `−512 A` with `UB = 0`; consumers must
honour the `_UB` bit. In practice `0x150` is packed within milliseconds of bring-up, long
before the first `0x280`.

---

## 4. Build and verify

```bash
cd BCM/Research && . .venv/bin/activate
python3 work/bscurrent-ms/00_recon.py        # re-derive mailboxes/CS/images (read-only)
python3 work/bscurrent-ms/04_carrier_hunt.py # carrier-byte selection + its controls
python3 work/bscurrent-ms/01_build_caves.py  # assemble + round-trip -> patch_blobs.json
python3 work/bscurrent-ms/02_build_vbf.py    # patch APP VBF, repair sum8 + CRC16 + CRC32
python3 work/bscurrent-ms/03_verify.py       # ALL checks must pass (exit 0)
```

`03_verify.py` — **ALL PASS**:

- both block CRC16, file CRC32, internal sum8 — OK
- hooks re-disassemble **from the rebuilt image** to `e_b 0x118000` / `e_b 0x118200`
- both caves re-disassemble to intent; per-cave assertions on the gate literals, the
  scratch address, exactly 2 `cmplw <mbreg>,r0` gates, exactly 5 `e_lbz` + 4 `e_stb`,
  the four UB/mask steps (`e_andi 0x3f`, `e_andi 0x20`, `e_slwi 2`, `se_or`), and the
  final `e_b` returning to the right address
- displaced replay: cave1 tail `5C EA 00 00`, cave2 tail `00 E7 B0 7D`
- **behaviour simulated over a real capture** (`hscan_remote_start.log`, 1128 `0x150`
  frames): HS-decoded vs MS-decoded value identical on every mirrored frame,
  **0 mismatches**, across **52 distinct current values (−189.12 A … +56.06 A)** — the
  instrument is proven able to see variation, so the null is meaningful. `_UB` is
  constant (0) in this capture, so the UB relocation is verified **structurally** (the
  asserted mask/shift instructions), not empirically — confirm it on the vehicle.
- negative control: non-gated mailboxes pass through byte-identical; MS `0x280` d2..d7 preserved
- OEM diff = **6 clusters / 350 B**, all accounted for: header `file_checksum`,
  HOOK1 `0xFC2C2`, HOOK2 `0xFC440`, CAVE1 `0x118000`, CAVE2 `0x118200`, sum8 `0x13FFFE`

---

## 5. Constraints and risks

- **Not yet run on an ECU.** Static + round-trip validity ≠ on-target behaviour
  (`AGENTS.md` rule 8). Validate with `candump` before trusting it.
- **Mutually exclusive with the other mailbox-injection mods in this repo.** `acc-fix`,
  `rke-lock`, `pwpck` and `pwmde` all hook the *same* two packer sites (`0xFC2C2`,
  `0xFC440`). The caves and scratch bytes here do not overlap theirs, so merging is a
  matter of chaining the cave bodies behind one pair of hooks — but the shipped VBF here
  is **OEM + bscurrent-ms only**.
- `0x280` d0/d1 are unbacked **in this application version**. On another image, re-run
  `04_carrier_hunt.py`: a different calibration may extend `present_mask`.
- The UB relocation to d0 bit 7 is **non-standard** — any consumer must be told. If a
  future signal ever needs `0x280` d0 bit 7, the value itself is unaffected (bits 5..0).
- MS-CAN is 125 kbps and `0x280` already exists, so there is **no added bus load**.
- Flash the full VBF; handle UDS `7F 31 78` as responsePending and wait for the final
  positive response (aborting after erase can brick the module).

---

## 6. Bench / vehicle validation

```bash
candump -l can0,150:7FF        # HS source
candump -l can1,280:7FF        # MS destination, simultaneously
```

Decode both and compare:

```python
hs     = (((d150[0] & 0x3F) << 8) | d150[1]) * 0.0625 - 512
ms     = (((d280[0] & 0x3F) << 8) | d280[1]) * 0.0625 - 512
hs_ub  = (d150[2] >> 5) & 1
ms_ub  =  d280[0] >> 7
# expect ms == hs sampled <=20 ms earlier, and ms_ub == hs_ub
```

Checklist:

1. BCM boots with no integrity/safe-mode fault and no new DTCs.
2. `0x280` d0/d1 track `0x150` over a **varying** current — crank the engine or switch a
   heavy load; a steady idle proves nothing.
3. `0x280` d0 bit 7 follows `0x150` d2 bit 5 — **confirmed on-vehicle** (see §6.1).
4. **`0x280` d2..d7 unchanged** vs a stock capture, and `0x281` unchanged.
5. Every other MS frame byte-identical to a stock baseline capture.
6. IPC (the only `0x280` receiver) shows no new faults, no spurious AdBlue warnings.

### 6.1 On-vehicle result — UB confirmed, and it is ALIASED

Flashed and captured. The mirror works; the value tracks and dithers by 1 LSB as
expected. The UB relocation is now **empirically confirmed**, closing the gap the
capture-driven simulation could not cover:

```
can1 280 ... 9F 43 ...     UB=1, raw=0x1F43 -> -11.8125 A
can1 280 ... 1F 43 ...     UB=0, raw=0x1F43 -> -11.8125 A   (same current)
can1 280 ... 1F 42 ...     UB=0, raw=0x1F42 -> -11.8750 A   (1 LSB dither)
can0 150 ... 50 ...        HS d2 = 0x50, UB=0
can0 150 ... 70 ...        HS d2 = 0x70, UB=1   <- same intermittent bit on HS
```

`0x9F` vs `0x1F` differ **only** in the relocated UB; `d0 & 0x3F` is `0x1F` in both.
The same intermittency is present on HS in `0x150` d2 bit 5 — it is simply less visible
there because it sits in a byte that also carries other flags.

**But it is not usable as a data-valid gate.** Source 20 ms vs carrier 200 ms is a 10:1
decimation (both measured from captures; 200 ms also matches the DB). The cave latches
every source TX and the carrier publishes the last latched value, so the ~1-in-10 UB
pulse is sampled asynchronously: the flag is **aliased** and carries no reliable meaning
at 200 ms. Treat it as informational; gate on plausibility (`raw != 0`, in-range) plus a
frame-arrival timeout instead. The current value itself is unaffected — it is a level, so
decimation costs only time resolution (5 Hz, ample for a display).

---

## 7. Definition of done — status

- [x] Source and destination mailbox indices, CS words and payload addresses re-derived,
      two independent methods each.
- [x] Destination free-byte claim proven **structurally** (`present_mask` 0xFC), with the
      criterion validated by retro-rejecting the known-bad `0x215`.
- [x] Caves round-trip; displaced OEM instructions replayed exactly.
- [x] Internal sum8 + both block CRC16 + file CRC32 pass.
- [x] Behaviour validated against a real capture with proven input variation.
- [x] OEM diff limited to hooks, caves and integrity fields.
- [x] BCM boots without safe mode / integrity fault (on-target).
- [x] `candump` on both buses confirms the mirror under varying current.
- [x] UB relocation confirmed on-vehicle (§6.1) — and found to be aliased at 200 ms.
