# PwPck 5→8 remap build v2 — run→remote-start conversion test

**Artifact:** `work/run_to_rs/JV6T-14C094-AD_peekpoke-pwpck.VBF`
`sha256 50c9cae01973745065aa9e0bf5734dd1e19568100cca9f51b9448333a13b8ef9`
Built `21_build_vbf.py`, verified `22_verify.py` → **ALL CHECKS PASSED**.
Source: stock `JV6T-14C094-AD.VBF` (`sha 1569cde589ec546f…`).

## v1 → v2: what was wrong and what changed
v1 (`d7eed0b1…`, flashed) had two flaws found on the car:
1. **No write service** — v1 chained only the peek cave, so `LOADVAL 0xDE4C` → `NRC 0x31`.
   No way to arm/disarm or supply the verdict.
2. **Armed by uninitialised scratch** — the "arm != 0" byte gate read `0x7D` at power-on
   (`docs/scratch_ram.md`'s zero-init assumption was wrong for that cell), so the remap ran
   from boot. Confirmed on the car: engine running showed `PwPck=8` (real 5, remapped) —
   proving the hook works, but the session never opened (latch/timers 0), matching analysis.

v2 fixes both:
- **peek → rs cave chain** (poke `LOADVAL/POKE8/16/32` + `RSCANCEL` from the proven
  `rs_blobs.json`). Deterministic RAM writes and the firmware's own session-cancel are back.
- **32-bit magic gate**: remap runs only when word `0x40011008 == 0xA5A5A5A5`. Uninitialised
  junk ≈ 1/4·10⁹ chance of matching, so default OFF is by construction, not by zero-init.

## Layout (all guards passed, OEM diff clean)
| edit | addr | bytes |
|---|---|---|
| peek hook | 0x10B764 | e_cmpli → e_b 0x118000 |
| peek cave | 0x118000 | peek service (438 B) |
| chain | 0x1181B2 | peek tail → e_b 0x119000 |
| rs cave | 0x119000 | poke+RSCANCEL service (1878 B) |
| pwpck hook | 0x49842 | e_stb → e_b 0x11A000 |
| pwpck cave | 0x11A000 | 5→8 remap, magic-gated (76 B) |

## Cave logic (round-trip verified)
```
load *(u32*)0x40011008 -> r0 ; r5 = 0xA5A5A5A5
if r0 != r5  -> passthrough
if r3 != 5   -> passthrough
r3 = 8
replay e_stb r3,0x23a(r31) ; return
```

## Test procedure (E4 v2, on the car — P, parking brake, open air)
Controls per AGENTS.md §8: `peek_read.py accept` (3 controls) first; `0x280` present =
engine truly running; null window; restore + re-read. **Every write is a poke; RSCANCEL and
disarm are the two independent stops.**

1. Flash this VBF. `peek_read.py accept` → PASS.
2. Confirm inert at boot: peek `0x40011008` → should NOT be `A5A5A5A5`; engine running →
   PwPck `0x40002F5A` reads the **true 5** (remap off). If it reads 8 here, STOP — gate wrong.
3. **Arm:** poke32 `0x40011008 = 0xA5A5A5A5`; re-read → confirm. Engine running: PwPck should
   now read **8** persistently (remap won the 30 ms race).
4. **Verdict one-shot:** poke8 `0x40002F7A = 1`, then poke8 `0x40003FFB = 0xFF`, once.
5. Watch: latch `0x40003CB0` b7, run timers `0x40009620/58`, relay `0x40003CB1`, and the
   real question — **main ignition dropping / dash going RS-dark** (MS 0x80, 0x3A0).
6. **Stops, in order of preference:** (a) `RSCANCEL` DID `0xDE62` → firmware's own cancel;
   (b) poke32 `0x40011008 = 0` → disarm, next 0x280 restores PwPck=5; (c) ignition ON→OFF.

## Reading the result (unchanged from v1 analysis)
- latch sets + timers count + **ignition drops / dash dark** → conversion works from PwPck
  alone; production cave = this hook + real trigger + one-shot verdict. **Win.**
- latch sets but ignition does NOT drop → relay still held by ign supervisor (0x40002E3F=7);
  needs the ign-code override too (sub-goal B, `analysis.md §3`).
- nothing sustains → capture which machine still refuses.

## Files
`20_build_cave.py`, `21_build_vbf.py`, `22_verify.py`, `pwpck_blobs.json`, `build_info.json`.

## What it is
Stock image + two edits only:
1. **peek/poke service** (reused shipped `peek_blobs.json`: hook `0x10B764`, cave `0x118000`).
   Peek's tail rejoins stock — **no seq/start-engine cave**. This build cannot start an
   engine from a CAN message.
2. **PwPck 5→8 remap** at the SINGLE RX commit point of `RXsig_PwPck_D_Stat` (`0x40002F5A`):
   - hook `0x49842` (`e_stb r3,0x23a(r31)`, byte-identical cflash↔merged) → cave `0x11A000` (58 B).
   - cave logic: `if arm && r3==5 → r3=8`, then replay the displaced `e_stb`, return.
   - **arm byte `0x40011003`**, zero-init scratch bank, **default 0 = inert**.

## Why a build, not a poke
The PCM rewrites `0x40002F5A` from HS `0x280` every 30 ms. A poke races that refresh and
loses (`run_lock.md §7.5`). The hook rewrites 5→8 on **every** commit, so PwPck reads 8
persistently — which is exactly the input the three sustain machines need:
`FUN_000AE8DC` (T:1→2), `FUN_000AD888` (arm+sustain), and it removes the `ign==7 && PwPck==5`
teardown trigger in `FUN_000AD26C`.

## Safety
- **Default OFF.** Inert until `poke 0x40011003 = 1`.
- **Off switch = disarm.** `poke 0x40011003 = 0` → next 0x280 frame (30 ms) restores true
  PwPck=5 → all three machines tear the session down normally. Ignition ON→OFF is the proven
  hard reset.
- **Unconditional remap was rejected** (would fire on every normal key start → RS mode always,
  15-min timer trying to kill a running engine). Arm-gated by operator's choice.
- Bus untouched: only the BCM's internal copy is changed; PCM/ABS still see real PwPck=5 on
  0x280 (possible cross-module DTC — watch for it).
- OEM diff = {peek hook+cave, pwpck hook+cave, sum8} only — verified clean.

## Test procedure (E4, on the car — P, parking brake, open air)
Verdict is supplied by poke this build (one new firmware element = only the remap).
Controls per AGENTS.md §8: peek-acceptance first; `0x280` present = engine truly running;
null window; restore + re-read.

1. `peek_read.py accept` — 3 controls pass.
2. Engine running under key. Confirm baseline: `0x40002F5A`=5, `0x280` present,
   latch `0x40003CB0`=0x00, run timers `0x40009620/58`=0.
3. **Arm:** `poke8 0x40011003 = 0x01`. Re-read `0x40002F5A` → should now read **8**
   (persistently, not decaying — the remap won the 30 ms race).
4. **Verdict one-shot:** `poke8 0x40002F7A = 0x01` then `poke8 0x40003FFB = 0xFF`, once.
5. Watch (fast sample): latch `0x40003CB0` bit7, run timers `0x40009620/58` counting,
   `0x40003CB1`/relay state, **and — the real question — does main ignition drop / dash go
   dark (MS 0x80 power_mode, 0x3A0 Ignition_Status)**.
6. **Disarm to stop:** `poke8 0x40011003 = 0x00`; if anything misbehaves, ignition ON→OFF.

### Reading the result
- **Latch sets + timers count + dash goes RS-dark + ignition drops** → conversion works from
  the PwPck discriminator alone; the production cave is this hook + an arm trigger + one-shot
  verdict. **This is the win condition.**
- **Latch sets + timers count but ignition does NOT physically drop** → BCM believes RS but the
  ignition relay is still held by the key/ign supervisor (`0x40002E3F`=7). Needs the ign-code
  override too (sub-goal B, `docs/run_to_rs/analysis.md §3`).
- **Nothing sustains** → PwPck=8 alone insufficient; capture which machine still refuses.

## Files
`20_build_cave.py` (assemble+round-trip), `21_build_vbf.py` (patch+integrity),
`22_verify.py` (independent verify), `pwpck_blobs.json`, `build_info.json`.
