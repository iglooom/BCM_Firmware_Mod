# bcm_only_takeover.md — run→RemoteStarted entirely inside the BCM (no PCM patch)

**Confirmed on the bench (operator):** driving pad 124 / PH12 / pin 141 HIGH = **12 V** on the
PCM-ignition output, LOW = **0 V**. That pin is the physical PCM run/ignition line — the PCM keeps
running iff this wire is held high. It does **not** obey the `Ignition_Status` CAN signal.

**Consequence (operator's insight, now grounded):** we do **not** need to patch the PCM. If the BCM
holds pin 141 high, the PCM stays powered regardless of PwPck / ignition mode. So the whole feature
becomes **BCM-only**: fake `PwPck=8` in the BCM's own RX copy (as the earlier `run_to_rs` build did)
to satisfy the BCM's RS machines + MS-CAN interior, **and** hold pin 141 high so the engine never
loses power when ign-code drops. No HS-CAN `0x150` emitter, no PCM VBF.

Image `JV6T-14C094-AD`. Levers verified in Ghidra (`work/pwpck-bcm/11..19_*.py`), byte-identical
owner↔build at every hook site.

---

## 1. Why BCM-only now works (what changed)

| earlier blocker | status now |
|---|---|
| Faking PwPck=8 stalled the engine: mode-5 PCM saw ign drop and shut down | **pin 141 held high keeps the PCM powered** — the PCM's power no longer depends on what the BCM reports |
| "Need genuine PwPck=8 → must patch PCM" | **False.** PwPck only gates BCM-internal RS machines + IPC; the *engine* stays alive on the wire. Fake PwPck in the RX copy is enough for the BCM side |
| ign_code 7→1 drop = engine death | With pin 141 pinned, ign_code may drop freely; the PCM ignores it (wire holds it up) |

The 12 V/0 V result is the proof: pin 141, not any CAN message, is the engine's run permission from
the BCM. Everything else (Ignition_Status, PtLatchActv) is derived/cosmetic.

---

## 2. Where pin 141 is driven from firmware (trace)

```
GPDO124 (0xC3F9067C)  <-- FUN_0003b4d2(0x7C, val)   [sole write HAL]
                      <-- FUN_00042f50(val)          [UNIQUE pad-124 wrapper @0x42F50]
                      <-- actuator table @0x016A18 slot (fn ptr in RAM, filled at init)
                      <-- dispatcher FUN_000378da(ctx)  [walks slots, calls slot.fn(0) = DRIVE LOW]
                      <-- two driver sweeps: 0x0385E6 (writes 0x40007211=7) and
                          0x03864A (writes 0x40007211=0)   -- an ign-on vs ign-off actuator sweep
```

The dispatcher calls the pad-124 wrapper with **`0`** on the ign-off sweep → pin LOW → PCM drops.
The exact trigger bit lives in a RAM-built actuator table (flash template is zeros), so it does not
resolve statically — **but we don't need it**: our hook at `FUN_00042f50` overrides the value
*after* the dispatcher decides, so whatever path drives the pin, we win. This is why the bench hook
already worked (12 V / 0 V on command).

---

## 3. The BCM-only hook set (three hooks, all proven byte-identical owner↔build)

| # | hook | site | OEM bytes | job | status |
|---|---|---|---|---|---|
| A | **pin-141 hold** | `FUN_00042f50` tail `0x42F54` `e_b 0x3b4d2` | `79 FF 85 7E` | force value=1 when armed → pin 141 stays 12 V → **PCM never loses power** | **BUILT** (`pin124_blobs.json`, cave `0x11A000`) |
| B | **PwPck RX fake 5→8** | `0x49842` `e_stb r3,0x23a(r31)` (writes `0x40002F5A`) | `34 7F 02 3A` | when armed & r3==5 → r3=8 before the store → BCM RS machines + IPC see RemoteStarted | to build (same as `run_to_rs/pwpck_build.md` hook) |
| C | **ign_code readers → 1** (optional) | RS-module readers of `0x40002E3F` in `0x0AC..0x0AF` | (per site) | feed the RS/teardown machines ign=1 so the session latch/relays hold and dark-dash derives | to build if B alone doesn't hold |

Plus the **MS-CAN interior sequencer** (already shipped & vehicle-confirmed:
`docs/run_to_rs/rs_interior_recipe.md`, cave `0x11B300`, hook `0xFC440`) for the dark cluster + RS
banner + audio-off — that half is done.

### Sequencer / arm discipline (one enum, sole writer)
`RS_Force_Mode` byte, default 0 = all hooks pass-through, 32-bit magic gate, reversible. Order:
```
1 ARM       set pin-141 hold (hook A) FIRST  -> PCM power guaranteed before anything drops
2 FAKE_8    hook B: PwPck RX copy 5->8  -> BCM RS machines confirm; teardown pair (ign==7&&PwPck==5) broken
3 (opt) ign readers -> 1 (hook C)       -> latch/relays hold; ign_code-derived IgnStatus=Off = dark dash
4 HOLD      steady; MS-CAN interior sequencer shows RS banner/dark/audio-off
5 EXIT      key/fob in cabin -> release hooks in REVERSE (pin-141 hold LAST) -> normal run restored
9 ABORT     -> immediate pass-through; pin-141 hold released last
```
**Critical ordering:** pin-141 hold (A) must be effective **before** PwPck/ign are faked, and
released **last** on exit — so the engine is never at risk of losing power during a transition.

---

## 4. What is already built vs to build

- **Hook A (pin-141 hold):** BUILT & verified — `JV6T-14C094-AD_pin124-bench.VBF`
  (cave `0x11A000`, arm `0x40011060`; 1=high/hold, 2=low, 0=OEM). Bench-confirmed 12 V / 0 V.
- **MS-CAN interior (dark dash + RS banner):** BUILT & vehicle-confirmed (`rs_interior_recipe.md`).
- **Hook B (PwPck RX 5→8):** design proven in `run_to_rs/pwpck_build.md` (hook `0x49842`, cave was
  `0x11A000` there — relocate, since pin-124 now uses `0x11A000`). Small cave: `if arm && r3==5 →
  r3=8; replay e_stb`.
- **Hook C (ign readers→1):** only if B alone doesn't hold the session; needs the reader enumeration.

---

## 5. Next bench step (decides whether C is needed)

On the flashed **pin124-bench** image (hook A live), engine running under the key:
1. Arm pin-141 hold: `poke8 0x40011060 = 1` → pin 141 = 12 V (already confirmed).
2. With pin held, drop ignition (button OFF / whatever drops ign_code) → **does the engine keep
   running?** (Expected YES — the wire holds the PCM up.) This is the decisive test that the
   BCM-only model is complete for the *engine-power* half.
3. If YES: build hook B (PwPck RX 5→8) + wire it and the pin-hold to one `RS_Force_Mode` gate, add
   the interior sequencer, and the full run→RS is BCM-only.

## 6. Safety
- Pin 141 is engine run-permission. Bench in P + parking brake + open air. Hook A default-OFF;
  `poke8 0x40011060 = 0` and BCM reset both restore OEM control instantly.
- Never release the pin-141 hold before the faked states are undone (ordering rule §3).
- Everything reversible, gated, simulated before combining.

## 7. Verified facts (this session)
- pin 141 = pad124 = PH12; GPDO124 `0xC3F9067C`; **HIGH=12 V, LOW=0 V** (bench).
- Unique driver `FUN_00042f50 @0x42F50` → `FUN_0003b4d2(0x7C,val)`; hook `0x42F54`, OEM `79FF857E`.
- Driven LOW by dispatcher `FUN_000378da` on the ign-off actuator sweep (`0x03864A`, `0x40007211=0`).
- PwPck RX commit `0x49842` `e_stb r3,0x23a(r31)` → `0x40002F5A`, byte-identical owner↔build.
- All hook sites byte-identical between `cflash.bin` (owner) and `flash_merged.bin` (build).
