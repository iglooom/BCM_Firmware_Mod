# BCM firmware release r2 — `JV6T-14C094-AD`

Modified application software for the Ford body control module (BCM), part number
`JV6T-14C094-AD`. r2 is **r1 plus two additions**:

1. **NEW: Steering-wheel vibration on a cross-traffic alert (CTA) in reverse.**
2. **NEW: Heated-steering-wheel status on MS-CAN** (`0x280` byte 0 bit 6).
3. Unchanged from r1:
   - steering-wheel cruise buttons with the older PCM (ACC-FIX);
   - fob lock with the ignition on, only when the key is outside;
   - battery current on MS-CAN;
   - raw TPMS on MS-CAN;
   - remote start without LOCK.

## Artifacts

| File | What it is | sha256 |
|---|---|---|
| `JV6T-14C094-AD_r2.VBF` | **The file to flash.** Application VBF only (EXE, 2 blocks, `0x10000..0x13FFFF`) | `f5c435b363ba2881d983162684e060b316b0fe549fb2a5a41a847a8fef0cf0c0` |
| `JV6T-14C094-AD_r2_merged.bin` | Flat image: OEM F124 @`0xC000`, **r2 application** @`0x10000`, OEM F10A @`0x140000`. For analysis and Ghidra only. **Do not flash.** | `c92cddbc613b2146e8c2b35d01c0db271042dd5263b0df79c5a50e9b683a528f` |

`SHA256SUMS` covers every file in this folder.

- **Calibration:** the VBF contains only the application, so the module keeps its calibration and
  configuration.
- **Target:** flash only a BCM whose `F188` reads `JV6T-14C094-AD`.
- **On-car status:** both additions were proven on the car separately: the CTA test build
  `work/cta-haptic/…r2test-ctahaptic.VBF` (`6fabdb44…`) and the HSW status build
  `work/hsw/…r1-hsw.VBF` (`acd9f0b5…`). The verifier shows that r2 contains both bodies
  instruction for instruction (§3.3). The only deliberate difference is the per-event cap,
  which r2 lowers from 5 s to 2 s so that an event gives at most two vibrations instead of
  four. **The combined r2 image itself has not been on the car yet.**

---

## 1. What changed in how the car behaves

### 1.1 CTA vibration in reverse — new in r2

| | Stock / r1 | r2 |
|---|---|---|
| Cross-traffic alert while reversing | Cluster warning and chime only | The same, plus a **steering-wheel vibration** |
| Vibration strength | — | **Your current LDW intensity** (Low / Medium / High from the cluster's lane-keeping menu) |
| Pattern | — | **At most two vibrations per alert event:** one at the start, a second 1.5 s later if the alert is still on. A longer alert gets no more. The next event (after the alert clears) gets its own two |
| After the alert | — | Nothing extra. Your intensity setting in the cluster is not changed |

**How it works.** The power steering plays a short preview vibration whenever the LDW
intensity it receives changes, and it plays it at the new value. During an alert the BCM
lowers the intensity it forwards to the camera by one step for 100 ms. When it moves back to
your setting, the steering vibrates at your strength. The cluster is shown your own value
throughout, so its stored setting cannot drift.

The alert source is the BCM's own cross-traffic frame to the cluster (MS `0x361`). An alert
counts only together with its update bit. If that frame stops for 1 s, the feature goes idle.

### 1.2 Heated steering wheel status on MS-CAN — new in r2

**Stock:** the heated-wheel state is not on CAN.

**r2:** MS `0x280` byte 0 bit 6 = 1 while the wheel module reports a non-zero status nibble
(its LIN status frame, byte 2 bits 3..0). It follows the wheel's own switch. The bit was
unused; the battery-current bits in the same byte (b7, b5..0) are unchanged. This is
status only: the BCM still does not switch the heater from CAN.

### 1.3 What did NOT change

- Every r1 behaviour (ACC-FIX, rke-lock, battery current, raw TPMS, lockless remote start).
- The cruise and lock frames.
- Calibration, configuration and bootloaders, and every other CAN frame apart from the three
  bits above: `0x0C8` intensity during an alert, `0x2A7` intensity echo held during the
  alert, and `0x280` d0 b6.
- The firmware passes its own internal checksum. All three integrity layers were repaired.

## 2. Flashing, rollback, verification

```bash
vbflasher flash --quiet-bus --yes release/r2/JV6T-14C094-AD_r2.VBF
```

- During erase the module answers `7F 31 78` (response pending). Do not interrupt the flash.
- **Rollback to r1:** flash `release/r1/JV6T-14C094-AD_r1.VBF` (`1d17b352…`).
- **Rollback to stock:** flash the OEM `JV6T-14C094-AD.VBF`.

**After flashing, check on the car:**

1. Boot with no safe mode or integrity fault.
2. The r1 features still work.
3. The CTA vibration works in R.
4. MS `0x280` d0 bit 6 follows the wheel heater switch.

**Checked offline** (`source/r2/03_verify.py`, log `03_verify.out`, ALL PASS):

| check | result |
|---|---|
| V1 integrity | both block CRC-16s, file CRC-32 and internal sum8 OK |
| V2 diff vs r1 | 1895 body bytes, all inside the two caves, sum8 and CRC-16 fields; header changes only `file_checksum`; hooks unchanged; both reference builds sha-pinned |
| V3a r1 + HSW preserved | each cave's first 307 instructions are identical to the on-car HSW build. The only changes are 6 branches to the new end and exactly 1 into the CTA block |
| V3b CTA preserved | the CTA block plus tail (99 / 100 instructions) is identical to the on-car CTA test build, with branch targets compared relative to the block. The one sanctioned difference is the cap compare (`e_cmpli` `0xF9` → `0x63`) |
| V4 emulation | Ghidra p-code emulation of the artifact's own cave bytes, both caves, against an independent model, 0 mismatches. Covers every CTA scenario (idle, L/R, Low/Med/High, missing update bit, stale source, invalid setting, echo hold) and the **two-per-event rule**: a 10 s R alert gives 2 dips (frames 0 and 75), and a following 10 s L alert gives 2 more (510 and 585). Also HSW status in 5 cases plus the battery-current copy, an ungated mailbox untouched, and ACC-FIX RES+ |

`reproduce.py` rebuilds r2 from the OEM VBF without Ghidra and byte-compares the result:
`python3 release/r2/reproduce.py` → `REPRODUCED`.

---

## 3. For agents — how r2 is built

Read the repo's `AGENTS.md` first. Every address here is specific to `JV6T-14C094-AD`.

### 3.1 Layers

1. OEM + four TX-mailbox mods (`inputs/combined_patch_blobs.json`) → combined build `c47b962d…`.
2. Plus five lockless-RS byte edits (`0xADF50..0xADF93`) → r1 `1d17b352…`
   (see `release/r1/README.md`).
3. **r2:** the same two hooks (`0xFC2C2` single-frame packer, `0xFC440` walker) and the same
   cave bases (`0x119000`, `0x119800`). Only the caves change: 1198 B → **1590 B** each
   (`inputs/r2_patch_blobs.json`). Guard: each cave must hold the r1 blob plus `0xFF` fill
   before it is overwritten.

### 3.2 Cave chain (dispatch on the mailbox CS register)

```
0xFFFC0080 HS 0x030 (MB0)   acc-fix            -> else
0xFFFC4090 MS 0x3A  (MB1)   rke-lock           -> else
0xFFFC00A0 HS 0x150 (MB2)   bscurrent capture
0xFFFC41F0 MS 0x280 (MB23)  bscurrent emit + HSW status d0 b6 (LIN 0x32 image 0x400007D6 & 0x0F)
0xFFFC4200 MS 0x281 (MB24)  tpms-raw           -> else (r2: was DONE)
0xFFFC4290 MS 0x361 (MB33)  CTA capture: alert = (d2 & 06)==06 or (d4 & 30)==30; age = 50
0xFFFC0090 HS 0x0C8 (MB1)   CTA emit: d4 bits 5:4 blip to the neighbour value for 5 frames per 75;
                            episode cap 100 frames -> at most 2 blips (frames 0, 75) per event
0xFFFC4240 MS 0x2A7 (MB28)  CTA echo hold: d7 bits 5:4 := user value while hold > 0
DONE: restore r0/r3/r4, replay the displaced OEM instruction(s), return to hook + 4
```

| Scratch RAM | Owner |
|---|---|
| `0x40011000` | acc-fix latch |
| `0x40011001..02` | rke-lock |
| `0x40011010..11` | bscurrent |
| `0x40011020..25` | CTA: alert, age, user intensity, phase, echo hold, run counter |

All of these lie in the zero-reference band (`docs/scratch_ram.md`). HSW status uses no
scratch.

### 3.3 Sources (`source/`)

| File | Role |
|---|---|
| `r2/01_build_caves.py` | Assembles the caves with Ghidra (VLE context, round-trip of every instruction). **It retypes nothing:** the r1 bodies, the HSW block and the shared tail are exec'd from `hsw/01_build_caves.py` (status-only configuration), and the CTA block from `cta-haptic/02_build_caves.py`. Its one override: the cap `RUNMAX` 250 → 100 frames (two vibrations per event) |
| `r2/02_build_vbf.py` | Writes the r2 caves into the r1 VBF and repairs the integrity layers |
| `r2/03_verify.py` | V1–V4 (above) |
| `cta-haptic/01_evidence.py` | Capture evidence: intensity change → PSCM torque oscillation; CTA alerts on `0x361` in reverse |
| `cta-haptic/04_verify.py` | The CTA test build's verifier |

Running the copies here needs the repo layout: `ghidra_proj`, `work/hsw`, `work/cta-haptic`.
The design write-ups are `docs/cta_haptic.md` and `docs/heated_steering_wheel.md` §7.

### 3.4 Integrity (repair order: data → sum8 → CRC-16 → CRC-32)

```
sum8   @0x13FFFE (u16) = sum(bytes[0x10000:0x13FFFE]) & 0xFFFF     r1 0xD4BF -> r2 0x70CE
CRC16  per VBF block, CRC-16/CCITT-FALSE                            0xA81C / 0x52E7
CRC32  zlib.crc32 from the first block's start field to EOF        file_checksum = 0xE2B3708C
```

### 3.5 Building r3 on top of r2

Keep clear of the following, or extend the chain in the same way (exact r2 bytes as guards,
then re-run every verifier):

- hooks `0xFC2C2`, `0xFC440`;
- caves `0x119000..0x119635` and `0x119800..0x119E35` (the slots end at `0x119800` and
  `0x11A000`);
- the lockless edits `0xADF50..0xADF93`;
- scratch `0x40011000..0x40011025`.

`EmulatorHelper.run()` loses VLE context at a taken branch: single-step and re-assert the
context (see `source/r2/03_verify.py`).
