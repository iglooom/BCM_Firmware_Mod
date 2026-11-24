# BCM firmware release r1 — `JV6T-14C094-AD`

Modified application software for the Ford body control module (BCM), part number
`JV6T-14C094-AD`. Five changes on top of the OEM firmware:

1. Steering-wheel cruise buttons work with the older PCM.
2. The fob can lock the car with the ignition on, but only when the key is outside the car.
3. Battery current is sent on MS-CAN.
4. Raw tyre pressure and temperature are sent on MS-CAN.
5. **NEW in r1:** remote start no longer needs a LOCK press first.

## Artifacts

| File | What it is | sha256 |
|---|---|---|
| `JV6T-14C094-AD_r1.VBF` | **The file to flash.** Application VBF only (EXE, 2 blocks, `0x10000..0x13FFFF`) | `1d17b352d6c7326685dd2ed26ffc9e7ef4665443a0d096c0a0f7ce8a2c5b69e5` |
| `JV6T-14C094-AD_r1_merged.bin` | Flat big-endian image, file offset == memory address: OEM F124 calibration @`0xC000`, **r1 application** @`0x10000`, OEM F10A @`0x140000`. For analysis and Ghidra only. **Do not flash.** | `8e1a1fa1b3595f6fbf3d6aefa889bff0757fcb2702c6a3f1a6266f76b29ba8d9` |

`SHA256SUMS` covers every file in this folder.

- **Calibration:** the VBF contains only the application, so the module keeps its existing calibration and configuration.
- **Target:** only flash a BCM whose `F188` reads `JV6T-14C094-AD`.
- **Bytes:** r1 is byte-identical to the test build the owner validated on the car
  (`work/combined-lockless-rs/…-locklessrs.VBF`).

---

## 1. What changed in how the car behaves

### 1.1 Remote start without LOCK first — **new in r1**

| | Stock | r1 |
|---|---|---|
| Fob sequence | **LOCK**, then **RS twice** within 3 s | **RS twice**. No LOCK press needed |
| Doors | Locked by the LOCK press | **Left as they were.** Remote start does not lock or unlock anything |
| LOCK, then RS twice (old habit) | Starts | Still starts. The LOCK just locks the doors, and the RS presses do the starting |
| RS presses themselves | Two presses | Unchanged. The same two RS presses, the same 3 s window and the same fob-identity check |
| Stopping a remote start with RS | Stops the engine | Unchanged |
| RS pressed with the ignition on | No action | Unchanged |
| Every other remote-start condition (hood, PATS, fuel, run timer, shutdown rules) | — | Unchanged. Still decided by the stock firmware |

The fob LOCK button now only locks the doors. It no longer arms remote start, so remote start is
armed by the first RS press instead.

**Residual risk accepted in r1:** while an RS press is being used to *stop* a remote start, the
press is passed to the stock stop logic as long as the BCM still shows the session as active. If
the BCM cleared that session flag while the button was still held, the rest of that held press
could arm a new start. It was not observed in the owner's testing of the test build. If it ever happens, the fix is a press-latch code cave (see §3.3).

### 1.2 Steering-wheel cruise buttons (ACC-FIX)

The car has a newer steering-wheel module than its PCM expects. Stock, the newer module's cruise
buttons are sent in a format the old PCM ignores, so cruise and the speed limiter cannot be
operated.

- **RES+** acts as **Resume** when cruise or the limiter is cancelled and a set speed is stored.
  Otherwise it acts as **Set+**.
- The choice is made when the button is pressed and held for the whole press, so a held button never
  flips between Resume and Set+.
- **LIM** operates the speed limiter (sent as the limiter button the old PCM understands).
- Nothing else in the cruise message changes.

### 1.3 Fob lock with the ignition on (rke-lock)

**Stock:** the BCM ignores the fob LOCK button whenever the ignition is on.

**r1:** with the ignition at Run, fob LOCK locks the car, but **only if the passive key is detected
outside the cabin**, so the key can never be locked inside a running car. Each press locks exactly
once. The BCM's own follow-up lock pulse is suppressed, which avoids a double actuation.

With the ignition off, the fob LOCK behaves exactly as stock.

### 1.4 Battery current on MS-CAN (bscurrent-ms)

**Stock:** battery current is only on HS-CAN `0x150`.

**r1:** it is also on MS-CAN `0x280`, bytes d0/d1, every 200 ms. Those two bytes are otherwise unused.

```python
cur_A = (((d0 & 0x3F) << 8) | d1) * 0.0625 - 512   # -512 .. +511.94 A
valid = d0 >> 7
```

### 1.5 Raw TPMS on MS-CAN (tpms-raw-ms)

**Stock:** tyre pressures are on MS-CAN `0x340` only. Those values are corrected for air pressure
and rounded to whole psi, and sensor temperature is not sent at all.

**r1:** MS-CAN `0x281` (stock: an always-zero frame) carries the raw sensor values every 200 ms.

```
d0..d3 = LF, RF, RR, LR pressure    kPa absolute, u8 (0 = invalid/fault)
d4..d7 = LF, RF, RR, LR temperature degC, s8     (-128 = invalid/fault)
```

### 1.6 What did NOT change

- Calibration, configuration, the bootloaders, all other CAN frames and the dashboard behaviour.
- Normal key start and stop.
- Central locking from the interior switch.
- The `0x340` TPMS frame (still the stock, corrected values).
- Remote-start run time and shutdown.
- The firmware still has to pass its own internal checksum. All three integrity layers were
  repaired, so the module boots normally with no safe mode.

## 2. Flashing, rollback, verification

```bash
vbflasher flash --quiet-bus --yes release/r1/JV6T-14C094-AD_r1.VBF
```

- During erase the module answers `7F 31 78` ("response pending"). Do not interrupt the flash.
- **Rollback to stock:** flash the OEM `JV6T-14C094-AD.VBF`.
- **Rollback to the previous build** (the four mods, without lockless remote start): flash
  `JV6T-14C094-AD_combined-accfix-rkelock-bscurrent-tpmsraw.VBF` (sha `c47b962d…`).
- Either VBF can be flashed as-is.

**Checked offline (`reproduce.py`, `source/*/0?_verify.py`):**
- VBF structure, both block CRC-16s, the file CRC-32 and the internal sum8.
- The release bytes rebuild exactly from the OEM VBF.
- The OEM diff is limited to the declared hooks, caves, edits and integrity fields.
- The patched instructions disassemble as intended, with OEM instruction boundaries.
- A behavioural model of the remote-start sequence passes, and so do the simulations of the
  earlier mods.

**Checked on the car:**
- ACC-FIX, rke-lock, bscurrent and tpms-raw were proven in the previous combined build. Their
  bytes are unchanged in r1.
- Lockless remote start was validated by the owner on the byte-identical test build.

**Not proven offline:** the behavioural model is a hand transcription of the firmware logic. It
shows the edits do what was intended, not that the vehicle responds that way. Only the on-car
checks above cover that.

---

## 3. For agents — how to reproduce r1

Read the repo's `AGENTS.md` first.

- **Addresses:** every address below is specific to `JV6T-14C094-AD`. Re-derive them for any other
  image.
- **Projects:** analysis addresses resolve in `ghidra_proj_fullflash` / `BCM_OwnerFlash`.
  Run `work/which_proj.py` to check.

### 3.1 One-command reproduction

```bash
cd /home/gl/Projects/ford/BCM/Research && . .venv/bin/activate
python3 release/r1/reproduce.py          # rebuild in memory, byte-compare -> "REPRODUCED"
cd release/r1 && sha256sum -c SHA256SUMS
```

`reproduce.py` needs no Ghidra. Its inputs are pinned by sha256:

- `JV6T-14C094-AD.VBF` (`1569cde5…`)
- `work/flash_merged.bin` (`172922b7…`)
- `inputs/combined_patch_blobs.json`: the assembled hooks and caves of the four TX mods

It applies the layers in this order:

1. The four TX-mailbox mods → must equal the combined build `c47b962d…`.
2. The five lockless-RS byte edits → r1.
3. Integrity repair after each layer.

`--write` regenerates the artifacts.

### 3.2 Layer 1 — four TX-mailbox mods (one shared hook pair)

| Item | Value |
|---|---|
| Hooks | `0xFC2C2` single-frame packer (OEM `5CEA0000`), `0xFC440` periodic walker (OEM `00E7B07D`). Each is an `e_b` to its cave; the cave replays the displaced instructions and returns to `+4`. |
| Caves | `0x119000` and `0x119800`: OEM `0xFF` fill, inside the sum8 range |
| Dispatch | On the mailbox CS register: `0xFFFC0080` `0x030` acc-fix → `0xFFFC4090` `0x3A` rke-lock → `0xFFFC00A0` `0x150` capture / `0xFFFC41F0` `0x280` emit (bscurrent) → `0xFFFC4200` `0x281` (tpms) |
| Scratch RAM | `0x40011000` acc-fix latch, `0x40011001/02` rke-lock latch and suppress counter, `0x40011010/11` bscurrent |
| Source | `source/combined/01_build_caves.py`: Ghidra VLE assembly with round-trip, opens `ghidra_proj` writable and rolls back. Also `02_build_vbf.py` and `03_verify.py`. |
| Docs | `docs/acc-fix.md`, `docs/rke-lock.md`, `docs/bscurrent-ms.md`, `docs/tpms-raw-ms.md`, `docs/combined-accfix-rkelock-bscurrent-tpmsraw.md` |

### 3.3 Layer 2 — lockless native remote start (5 in-place edits, no cave)

All five edits are in the state-6 (idle) arm (`caseD_6`) of `APP_rs_seq_machine` @ `0x0ADE12`.

| Address | OEM → r1 | Instruction | Purpose |
|---|---|---|---|
| `0x0ADF50` | `30040016` → `3005A6C4` | `e_lbz r0,-0x593c(r5)` | Read the RS session latch `0x40003CB0` (`r5` = RS block `0x400095EC`) instead of config byte `0x8116` |
| `0x0ADF54` | `2A10` → `2A00` | `se_cmpi r0,0x0` | |
| `0x0ADF56` | `7A120140` → `7A020140` | `e_bne 0xAE096` | Session active → return (stock RS-stop path untouched) |
| `0x0ADF62` | `2A10` → `2A80` | `se_cmpi r0,0x8` | Arm on RFA enum 8 (RS) instead of enum 1 (LOCK) |
| `0x0ADF92` | `4870` → `4820` | `se_li r0,0x2` | Idle → state 2. That is the stock state after LOCK plus the first RS frame (`8→2`), so states 7 and 8 are skipped |

How the state machine runs. Each frame is (enum, bit 4 of the committed code `0x40002DA2`); the
validity strobes are `0x400095E1/E2`, and the fob ID is stored at `0x4000966B`.

```
stock :  6 -LOCK-> 7 -bit4=0-> 8 -RS-> 2 -bit4=0-> 3 -RS,bit4=1-> 4 (verdict)
r1    :  6 -RS--------------------->  2 -bit4=0-> 3 -RS,bit4=1-> 4 (verdict)
```

- **Kept from the stock arm:** the validity, fob-ID ≠ 0 and second-strobe checks, the fob-ID store
  and the `+0x90` flag set, all unchanged.
- **Boundaries:** instruction lengths are unchanged, so no instruction boundary moves.
- **Side effect:** the config gate `0x8116 == 1` ("RS disabled") is dropped. It reads 2 on this car.
- **Derivations:**
  - `docs/rs_seq_state_poke.md`: the states
  - `docs/vehicle_session_rs_seq.md`: stock sequence measured on the car
  - `docs/native-rs-handover-plan.md` §2: the earlier lockless variant
- **Encodings:** produced by Ghidra's VLE assembler (contextreg `0x20000000`).
- **Source:** `source/lockless-rs/01_build_vbf.py` (build), `02_verify.py` (integrity, diff
  scope, VLE disassembly of the artifact bytes, state-machine model).

**Why this replaces the earlier lockless patch.** The earlier patch (`work/rs-doubleclick-test/`)
needed a hook and a cave to remap enum 8→1, and its `0xADF92` edit also redirected genuine LOCK
presses. r1 has no hook and no cave, and LOCK no longer touches the remote-start state machine.

**If the stop-press restart (§1.1) is ever seen:** add a scratch press latch that inhibits arming
from the moment the session latch is seen until the committed code returns to enum 0. That needs a
cave hooked at `0xADF5E` (OEM `A1042EF0`, displaces `se_lhz` + `se_andi`).

### 3.4 Integrity (repair order: data → sum8 → CRC-16 → CRC-32)

```
sum8   stored at 0x13FFFE (u16) = sum(bytes[0x10000:0x13FFFE]) & 0xFFFF   OEM 0x7572 -> r1 0xD4BF
CRC16  per VBF block, CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF)        0x0952 / 0x52E7
CRC32  zlib.crc32 from the first block's start field to EOF -> header file_checksum = 0x5FF52F18
```

### 3.5 Building r2 on top of r1

1. Start from `JV6T-14C094-AD_r1.VBF`, or extend `reproduce.py` with a new layer.
2. Guard every edit with its expected r1 bytes.
3. Keep clear of:
   - the hooks `0xFC2C2` and `0xFC440`
   - the caves `0x119000..0x119FFF`
   - the edits `0xADF50..0xADF93`
   - scratch `0x40011000..0x40011011`
4. Repair all three integrity layers.
5. Re-run every verifier.
6. Add a section here contrasting stock and new behaviour.
