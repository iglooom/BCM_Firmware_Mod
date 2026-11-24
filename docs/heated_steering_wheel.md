# Heated steering wheel (HSW) — where the state lives in the BCM

Scope: application `JV6T-14C094-AD` (owner/full-flash project `ghidra_proj_fullflash`, which matches
the car's `F188`). All addresses are version-specific.

## 1. Summary

| Question | Answer | Evidence |
|---|---|---|
| Does the BCM switch the heater? | **Only by command over LIN.** The heater MOSFET and the panel switch are on the steering-wheel module (SWM). The BCM sends an ON command plus level and auto-off time in LIN frame **`0x21`**. | code (a), §3–§4 |
| Does the BCM see the panel switch? | **No input path from a switch into the BCM's HSW logic.** The BCM's ON command is issued **only while the power-pack status is 8 = remote-started** (HS `0x280` byte 4 low nibble; 5 = normal running). While driving the module works on its own switch. | code (a), §4; captures §6 |
| Where is the BCM's own ON command? | RAM **`0x40003007` bit 7**. It is transmitted as LIN `0x21` byte 0 bit 4. | code (a) |
| Where is the SWM's reported state? | LIN **`0x32`** (SWM → BCM) byte 2 low nibble → RAM **`0x40003024`** → `0x40003CE5` bit 2 (= nibble ≠ 0). The meaning ("heater active/level") is **inferred**: no consumer reads it. | code (a); semantics (d) |
| Is any of this in a DID? | **No.** No DID reader references the HSW cells or the LIN `0x21`/`0x32` images. 430 readable DIDs (default session plus `27 03`) showed no bit that tracks HSW on/off. 26 DIDs need the programming-session unlock and remain unread. | code (a) + vehicle snapshots |
| Is it on CAN? | **Not in stock firmware.** No CAN TX signal is sourced from any HSW cell (the TX signal dictionary has only the six LIN `0x21` setters). The MS `0x180` request field is RX only. The `hsw` mod (§7) adds status on MS `0x280` byte 0 bit 6 and a request input on MS `0x160` byte 0 bits 3..2. | code (a) + `mscan_hsw_onoff.log` |
| What is visible over diagnostics? | **DTCs** for the SWM fault flags (§5) and the configuration in `DE00`. | code (a) |

Evidence classes: (a) instruction-level, (b) table/data, (c) vehicle observation, (d) inference.

## 2. Configuration (DID `DE00`)

The `DE00` serializer `APP_did_did_DE00_read @0x0E1702` places these UCDS fields:

| UCDS field | `DE00` payload | Working RAM | Car value |
|---|---|---|---|
| `BCD_HSW_Feature` (3 bits) | byte 9 bits 7..5 | `(0x40002481 >> 1) & 7` **4** = soft switch + remote start (live read 2026-11-11; the older UCDS dump in `docs/ucds/DE00_decoded.md` shows 1) |
| `BCD_HSW_AutoShutOffTime` | byte 31 high nibble | `0x40002490 >> 4` | 1 = 10 min |
| `BCD_HSW_TempSetPt` | byte 31 low nibble | `0x40002490 & 0x0F` 0 = default (Level 2) on the live read |
| `BCD_ELC_Load_HSWM` | byte 32 bit 7 | `0x40002491` bit 7 | 1 (load-management entry) |

The feature enum is `0` none, `1` HSW, `2` soft switch, `3` remote start, `4` soft switch + remote start.

## 3. LIN frames (Volcano LIN frame table)

Records are 0x18 bytes: two driver pointers, frame-image pointer, state pointer, then
`mask, mask, length, direction, PID, …`. Direction is `01` = BCM publishes and `02` = BCM subscribes.
The lengths are confirmed by the images being contiguous.

| Record | LIN ID (PID) | Dir | Image | Len | HSW content |
|---|---|---|---|---|---|
| `0x14E7F4` | **`0x21`** (`61`) | BCM → SWM | `0x40000803` | 4 | command, §4.3 |
| `0x14E80C` | `0x23` (`A3`) | BCM → | `0x40000807` | 4 | — |
| `0x14E854` | **`0x32`** (`32`) | SWM → BCM | `0x400007D4` | 8 | status and faults, §4.1 |
| `0x14E83C` / `0x14E86C` | `0x11` / `0x22` | → BCM | `0x400007E0` / `0x400007DC` | 2 / 4 | — |

Which LINFlex instance carries these frames was not traced. `owner_flash_layers.md` §24.2 shows that
LINFlex_0 is the SWM master.

## 4. The HSW chart

Code is at `0x64B4A..0x64EEE`. The step is entered at `0x64C2C`, and `FUN_00064ef2` (called from
`APP_feature_init @0x627E4`) initialises it. Bases are `r31 = 0x40002D20`, `r29 = 0x40002468` (DE00)
and `r30 = 0x40003C0D`. The state word is **`0x40007FEC`**.

### 4.1 Inputs (decoded in `FUN_00048c9e` via `VOL_sig_get8`)

| Cell | Source | Use |
|---|---|---|
| `0x40003024` | LIN `0x32` byte 2 bits 3..0 | `0x40003CE5` bit 2 = (≠ 0); written only, never read elsewhere |
| `0x40003006` b5 / b4 / b3 | LIN `0x32` byte 2 b5 / b4 / b6 | fault flags (DTCs §5); b5, b4 block the ON command |
| `0x40003006` b2 / b1 / b0 | LIN `0x32` byte 1 b4 / b2 / b3 | fault flags; b1 blocks the ON command |
| `0x40003007` b5 / b4 | LIN `0x32` byte 2 b7 / byte 1 b0 | fault flags; both block the ON command |
| `0x40003023` b7 | LIN `0x32` byte 1 b1 | fault flag; blocks the ON command |
| `0x40003048` | MS `0x180` byte 7 bits 3..0 (HVAC heated-wheel request) | soft-switch level, used only when feature = 4 |
| `0x40002D26` b4 | remote-start code `FUN_000ac6b6` / `FUN_000aca24`, from `0x40001DB1` bit 2; restored at start-up by `FUN_0002ef12` | **ON trigger for feature 1/2/3** |
| `0x40002F5A` | power-pack status, HS `0x280` byte 4 b3..0 (5 running, 8 remote-started) | gate: `== 8` everywhere in the chart |

### 4.2 Sub-charts in `0x40007FEC`

- **Fault, bits 29:28.** State 2 = OK and 1 = fault. Fault means any of `0x40003006 & 0x32`,
  `0x40003007 & 0x30`, `0x40003023` b7, or `0x40003C0F` b6. It is mirrored into `0x40003C0D` bit 1.
- **Level, bits 31:30.** With feature = 4 and power-pack status 8 (remote-started), `FUN_00064b4a` maps the HVAC request
  2/4/6 → level 1/2/3 into `0x40003008`/`0x40003009`. Otherwise `0x40003009` = DE00 set-point and
  `0x40003008` = 0.
- **ON command, bits 27:26** (output `0x40003007` bit 7):
  - **OFF → ON** when power-pack status = 8 (remote-started), there is no fault, `0x40003006` b7 = 0, and either
    (feature = 4 and `0x40003008` ≠ 0) or (`0x40002D26` b4 = 1 and feature ∉ {0, 4}).
  - **ON → OFF** when power-pack status ≠ 8, `APP_rs_session_cancel` (`0x40003CB2`) b6, `0x40003006` b7,
    a fault, or (feature = 4 and `0x40003008` = 0).

The BCM therefore commands the heater **only during remote start**, whatever the feature value. In normal
running (status 5) the ON command stays 0 and the panel switch acts inside the SWM. Confirmed on the car:
with feature 4 and the HVAC requesting 0 the wheel switch still switched the heater (2026-11-11 tests).
Power-pack values per capture: every `hscan_*` drive log reads 5 only; every remote-start log reads 8
(1/2/4 while starting).

The chart's power-pack compares, all `e_lbz r?,0x23a(r31/r7); se_cmpi r?,0x8; se_b{eq,ne}`:
`0x64BCC` (level init), `0x64DD8` (level state 1), `0x64E0E` (level state 2), `0x64E50` (OFF → ON),
`0x64E9C` (stay ON). The DTC monitor-enable conditions at `0xDB56E`/`0xDB91C` use the same cell.

### 4.3 Outputs → LIN `0x21` (set in `FUN_0004b7b0 @0x4C084..0x4C0D2`)

| LIN `0x21` | Mask | Source |
|---|---|---|
| byte 0 bit 6 | `0x40` | `0x40003006` b7 (= `0x40003CE5` b3) |
| byte 0 bit 5 | `0x20` | `0x40003006` b6 |
| **byte 0 bit 4** | `0x10` | **`0x40003007` b7 — ON command** |
| byte 0 bits 3..0 | `0x0F` | `0x40003008` (soft-switch level) |
| byte 1 bits 7..4 | `0xF0` | `0x40003005` (auto-off time code) |
| byte 1 bits 3..0 | `0x0F` | `0x40003009` (level / set-point) |

## 5. DTCs from SWM fault flags (`FUN_000f376c`)

The 3-byte codes passed to `FUN_000f36ba` are decoded in standard SAE form:

| Flag | LIN `0x32` bit | Code |
|---|---|---|
| `0x40003007` b4 | byte 1 b0 | `E10A11` = U210A-11 |
| `0x40003023` b7 | byte 1 b1 | `E10A15` = U210A-15 |
| `0x40003007` b5 | byte 2 b7 | `E00223` = U2002-23 |
| `0x40003006` b1 | byte 1 b2 | `912B49` = B112B-49 |
| `0x40003006` b2 | byte 1 b4 | `93BE11` = B13BE-11 |
| `0x40003006` b3 | byte 2 b6 | `93BE15` = B13BE-15 |
| `0x40003006` b4 | byte 2 b4 | `935C11` = B135C-11 |
| `0x40003006` b5 | byte 2 b5 | `935C15` = B135C-15 |

The monitor-enable conditions at `0xDB56E` / `0xDB91C` (unswept) require feature 1..4, and
(ignition code 7 or power mode 8), and `0x40003C4F` = 1.

## 6. Vehicle observations (c)

- `mscan_hsw_onoff.log` (MS-CAN, two on/off cycles): the HVAC request field in `0x180` stayed `0`
  (Off, update bit set) in all 442 frames. No BCM-transmitted bit toggled with the stimulus.
- DID snapshots (`work/hsw-did/`, made with `work/did_snapshot.py`): four OFF and two ON states,
  each with 2–3 reads. No bit was constant in every OFF read and inverted in every ON read, in 430 DIDs.
  `FD00` byte 8 bit 6 looked like a hit, but a 90 s poll (`work/did_poll.py`) showed it toggling in a
  fixed rhythm independent of the stimulus (aliasing).
- `22 DE AD …` (peek) is not present in the car's image.
- `mscan_hsw3.log` (debug image, MS `0x281` = HSW internals, engine running, 2026-11-12): SYNC request
  3.73–8.33 s → the chart went ON within 0.2 s and the LIN `0x21` byte 0 image read `0x13` (ON, level 3, no
  inhibit, no fault) for 4.4 s, but LIN `0x32` byte 2 stayed `0x00`. Wheel switch 11.73–15.73 s → byte 2
  `0x02`, BCM command `0x00` throughout. So the BCM does command the module while driving; the module did
  not report on. Open: whether it ignores bit 4 outside remote start, or heats without reporting it in
  byte 2 (the nibble may be its switch state only). No capture on disk has an HVAC heated-wheel request
  ≠ 0 (no remote-start-with-HSW reference).

## 7. SYNC status mod — `work/hsw` (r1 + heated-steering-wheel status on MS `0x280`) — **status-only release; SYNC control abandoned (2026-11-12)**

> **Shipped in `release/r2`** (r1 + this status block + CTA haptic, sha256 `f5c435b3…`). r2's verifier
> pins this build (`acd9f0b5…`) and proves its cave stream is preserved instruction for instruction.
>
> **Current release (status only):** r1 + the 8-instruction status block in both TX caves: MS `0x280` d0 bit 6
> = (LIN `0x32` image byte 2 `0x400007D6` & `0x0F`) != 0. No other change to r1 (no LIN, chart or edit
> outside caves 1/2). Artifact `work/hsw/JV6T-14C094-AD_r1-hsw.VBF`, sha256
> `acd9f0b51f44d14727c0f895a1f697cad78d9663088b68575c78b1a79c7034b1`; `03_verify.py` PASS (0 failures: 1175
> differing bytes all inside caves 1/2 + sum8, one inserted run per cave, every branch target remapped,
> status block checked on 3,911,856 inputs). The status bit was confirmed on the car in R3..R8 captures
> (follows the wheel switch). Rebuild: `01_build_caves.py` (no flags), `02_build_vbf.py`, `03_verify.py`.
> The SYNC-control experiments (`--control`) are kept in the builder for reference only.
>
> **R8 result** (`mscan_hsw8.log`): the hooked copier `FUN_000faf7a` ran (65 counter values) but only ever
> sent buffer `0x40007B54`: it is not the wheel-module LIN path, so R7/R8 never reached LIN `0x21`.
> Open for a future attempt: find the transmit path that serves the LIN `0x21`/`0x32` frame table
> (`0x14E7F4`, schedule root `0x1450A0`, selected in `FUN_00052546`) and apply the module's required
> layout there (`SASM/README.md`).
>
> **R4 and R5 both failed on the car** (`mscan_hsw4.log`, `mscan_hsw5.log`: MS `0x160` level 3 reached the
> BCM, no heat). R4 wrote the module's remote request in direct byte order, R5 in reversed order (reversal
> proven only for LIN `0x32`). Each was correct under its own order, so the order alone cannot explain both.
> Remaining known gate (module firmware): a remote request starts heating only if the rim temperature is at
> or below the remote threshold (ROM default 22 °C, EEPROM may override) or the button is pressed.
> The module has no memory-read service (`23` → NRC 11) and no DID for the heater state or LIN inputs.
>
> **R6** (`mscan_hsw6.log`, warm car): the BCM sent the R6 bytes during the SYNC request; no heat. The debug
> frame showed image `0x805` alternating `0x50`/`0x00`: an OEM routing record (`0x14957C`, flash outside
> the application block) copies the power-pack status (HS `0x280` d4, mask `F0`) into `0x805`. With the
> module decode this gives the 3-byte reversed mapping in `SASM/README.md`: the module needs power-pack
> state **8** (remote-started) in `0x805` hi and the request in `0x803` b4.
>
> **R7 (current, debug image, not yet on the car):** override at transmit time so the asynchronous routing
> write cannot undo it: `0xFAF7A` (`FUN_000faf7a` prologue `e_stwu r1,-0x18(r1)`, the LIN0 TX copier, r3 =
> frame descriptor, `*(r3)` = data source) → `e_b 0x119E00`. The cave replays the prologue; if the data
> source is `0x40000803` and the gateway level ≠ 0 it sets `0x805` hi = 8 and `0x803` b6..4 = `001`.
> **Unverified:** whether this copier serves the wheel-module LIN and whether its data source is the image
> `0x803` or the staging buffer `0x40000D88` (ROM frame entry +0xC). The debug frame (MS `0x281`) carries
> image `0x803..0x805`, staging `0xD88..0xD8B` and the status byte to settle it
> (`work/hsw/decode_dbg.py`). Artifact `work/hsw/JV6T-14C094-AD_r1-hsw-debug.VBF`, sha256
> `f579daf852b0f1cef7e6766d00384112ff678baefbdfb9316ec1724a691ff5d0`; `03_verify.py` PASS (0 failures).
> **R7 result** (`mscan_hsw7.log`): the override never fired (image `0x803..0x805` stayed `00 10 50` during
> both SYNC requests). Staging `0x40000D88..8B` is a same-order copy of the image (`00 10 50 00`).
>
> **R8 (current, debug image):** same hook; the cave also matches source `0x40000D88`, and records the last
> copier source pointer (`0x40011080..83`) and a call counter (`0x40011084`, proven-free band
> `0x40010501..0x40013FA0`). The debug frame shows them, so the next capture tells whether this copier runs
> and which buffers it sends. sha256 `aae15e21a0f8a4793c77d042040e98dfa1328b2763ad35d24387a16bffe03545`;
> `03_verify.py` PASS (0 failures).
> The R2/R3 notes below are history.

> **R2 failed on the car (2026-11-11, `mscan_hsw.log`):** after flashing R2 the wheel's own switch no longer
> switched the heater. Gateway side worked (`0x160` d0 `01` → `0D` at 3.34 s, back at 5.18 s); `0x280` d0 b6
> stayed 0 throughout. Cause (code (a), the only LIN `0x21` difference to r1 while driving with no request):
> with the level chart now in its soft-switch state, `FUN_00064b4a`'s "no level requested" branch `0x64B70`
> set `0x40003006` b7 = **LIN `0x21` byte 0 bit 6 = 1**. Stock drives that bit from `0x40003CE5` b3, which only
> the electrical load-control code writes (`0x66086`, `0x68594`, both reading `BCD_ELC_Load_HSWM`), so bit 6
> is the module's **load-shed / inhibit** input and R2 inhibited the module permanently. Stock r1 sets it to
> 1 in that branch only during remote start without a heat request.
>
> **R3 fix:** `0x64B70` `e_add16i r7,r6,0x2e4` → `e_b 0x119E00`; cave3 `0x119E00` (9 instructions) = the
> stock branch with b7 = `0x40003CE5` b3 instead of 1 (`3008 = 3009 = 0`; `r6`/`r7`/`r0` scratch, as the stock
> `0x64B82` path). Effect: no request → inhibit = load-shed flag, exactly the stock non-remote-start law; a
> remote start without heat request no longer inhibits the module's switch.
>
> **R3 artifact:** `work/hsw/JV6T-14C094-AD_r1-hsw.VBF`, sha256
> `a8e01adcbb37af081d67494b33c5e9bde36bbc07f8284c9af067a87a03b260ee` (sum8 `0x4AD6`, CRC-32 `0x6E717FE8`).
> `work/hsw/03_verify.py`: PASS, 0 failures (1357 bytes in 16 spans; adds cave3 re-disassembly and a
> 65,536-case execution check of the inhibit law). The tables below describe R2's parts, all kept in R3.
> Not yet known: whether the module heats on the BCM ON command while driving (the R2 SYNC request lasted
> 1.8 s with the inhibit cleared and gave no status bit).

Goal: switch the heater from the SYNC climate screen and show its real state there. Route: SYNC → ppc-fw
gateway → MS `0x160` → BCM → LIN `0x21` → wheel module; module → LIN `0x32` → BCM → MS `0x280` → gateway → SYNC.
The HVAC is not involved (its stock image stays).

**R2 artifact (superseded, do not flash):** `work/hsw/JV6T-14C094-AD_r1-hsw.VBF`, sha256
`8ddfaf28c1f94491da65eba757ec80594fc738292e88cd3a50117c9775bfa124`, application VBF only (EXE, 2 blocks).
Base = `release/r1/JV6T-14C094-AD_r1.VBF` (sha `1d17b352…`), proven to be the car's image by matching all
394 application `36` chunks of the 2026-10-18 VBFlasher log. Rollback = flash r1.

### 7.1 Wire contract

| Direction | Frame | Bits | Meaning |
|---|---|---|---|
| gateway → BCM | MS `0x160` (gateway/IPC illumination, 200 ms + on change) | byte 0 b3..2 | requested level: 0 off, 1..3 = level 1..3. DBC-free; the BCM MS RX record (mb57, copy mask `0xC3`) copies d0 to `0x40000944`; no other reader |
| BCM → gateway | MS `0x280` (BCM, 200 ms) | byte 0 b6 | module heater status = LIN `0x32` byte 2 nibble ≠ 0. Byte 0 is unbacked (bscurrent writes b7 UB and b5..0; b6 was free) |

### 7.2 BCM changes (all derived and checked by `work/hsw/`)

| Where | Change |
|---|---|
| caves `0x119000` / `0x119800` (r1 combined chain) | 20-instruction block appended to the bscurrent **emit** side (gate `0xFFFC41F0` = MS `0x280` mailbox), before its `e_b DONE`: set `0x280` d0 b6 from `0x400007D6 & 0x0F`; then `0x40003048` = `0x180` d7 nibble (`0x40000916`) if non-zero (stock HVAC remote-start request), else `((0x160 d0 >> 2) & 3) × 2`. Uses only r0/r3/r4 (restored by the shared tail) |
| `0x04AC02` | `e_stb r3,0x328(r31)` → `e_or2i r3,0x0`: the 0x180 RX decode no longer writes `0x40003048` (its only writer); `r3` is dead afterwards |
| `0x064BD0/D2`, `0x064DDC/DE`, `0x064E12/14`, `0x064E54/56`, `0x064EA0/A2` | power-pack compare `se_cmpi r,8` + `se_beq/bne` → `se_cmpli r,5` + `se_bge/blt` (status ≥ 5 = running or remote-started) |
| `0x13FFFE`, block CRC-16s, file CRC-32 | repaired (sum8 `0xD4BF` → `0x5B60`, CRC-32 `0x35E77CC5`) |

`BCD_HSW_Feature` must stay **4** (the car's value): the chart uses `0x40003048` only for feature 4.

### 7.3 Verification (`work/hsw/03_verify.py`, log `verify.log`): PASS, 0 failures

V1 every block CRC-16, file CRC-32 and sum8 of the built and the base VBF; V2 all 1329 differing bytes inside
the 14 expected spans, hooks unchanged; V3 Ghidra re-disassembly: each cave = r1's stream with exactly one
inserted run of 20 instructions right after the `0x280` emit's d1 store, every other branch target mapping
to the same instruction, block identical in both caves, all 11 edits decode as intended; V4 the block
executed from its disassembly over 3.9 M input combinations matches the spec, and the 5 edited branches
equal "status ≥ 5" for all 16 values.

### 7.4 Gateway (`IPC/ppc-fw/emu/src/gw_cgea.c` `cg_hsw_*`, `veh_tx.c` `I_160`)

A SYNC press (I-CAN `0x362` code 30, edge) requests level 3 if the display is off, else 0. The request drops
when the module's status falls after being on (its own timer or switch) and at ignition not Run/Start; a
change sends `0x160` at once. Display (I-CAN `0x360` steering-wheel-heat status and button fields) = `0x280` b6 OR the
HVAC's `0x180` request; `0x280` lost → off. A heater started with the wheel's own switch cannot be switched
off from SYNC (the BCM already commands 0 then). Host tests: `test_gw` (and two mutations proving they fail).

### 7.5 Car test (to run after flashing)

1. Boot: no BCM integrity fault; acc-fix, rke-lock, bscurrent (`0x280` d0 b7/b5..0) and tpms-raw unchanged.
2. **Status inference test first (no SYNC):** engine running, press the wheel's own switch on/off.
   `0x280` d0 bit 6 must follow. If it does not, the LIN `0x32` nibble is not the heater status — stop.
3. SYNC press with the engine running: `0x160` d0 b3..2 = 3, wheel heats, SYNC icon on; press again → off.
4. Remote start with wheel heat: still works (HVAC `0x180` = 6 path).
5. Ignition off while on: request 0, heater off.

## 8. Regenerate

```bash
. .venv/bin/activate
python3 work/hsw/01_build_caves.py      # assemble + round-trip caves, cave3 and edits (ghidra_proj)
python3 work/hsw/02_build_vbf.py        # r1 + blobs -> VBF, repair sum8/CRC16/CRC32
python3 work/hsw/03_verify.py           # V1..V4
python3 work/owner/400_hsw_refs.py 0x40003004:7 0x40003024 0x40007fec:4 --fn 0x64b4a 0x64ba8
python3 work/owner/401_dis.py 64b40:64f30 4bfd0:4c0f0 4a280:4a380
python3 work/owner/gw_dec_owner.py 0xE1702 0xF376C
```

Signal-to-descriptor rows come from `work/owner/rx_signal_dict.json` and `work/owner/tx_signal_dict.json`.
