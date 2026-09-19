# Ignition-code supervisor — disassembly and intercept analysis

Goal: make the BCM stop reporting ign-code `0x40002E3F` = 7 ("running under the
button") while the engine runs, so the RS session machinery (which needs ign≈1)
can hold — i.e. actually drop main ignition. Sub-goal B from `analysis.md §3`.

Source: `ghidra_proj_fullflash`. Decompiles: `dec_ignsup.txt`, `dec_dispatch.txt`.
Recon: `31_ignsup_recon.py`, `32_hooksite.py`.

## Vehicle fact that reframes this
**No physical ignition lock — Start/Stop button only.** So the ign-code is NOT
read from a mechanical key contact; it is computed entirely in firmware from the
button/power-mode request. There is therefore **no hardware interlock physically
holding the ignition relay** — the firmware owns ign-code AND the relays, so
dropping ignition on a running engine is reachable in principle (not blocked by
a wire), exactly as the genuine RS state proves (ign=1 while running).

## Structure of the supervisor
- `0x40002E3F` (ign-code) + mirror `0x40002E41` are written by **~20 store
  instructions** spread across one large fallthrough routine `0x6A69A..0x6B5xx`
  (`FUN_0006A7AE` dispatch → branches). Each branch writes a **literal** ign
  value (1/2/3/4/6/7/9) chosen from the decoded button input `*r28` and phase.
- `FUN_0006A69A` is the commit epilogue: `DAT_40002E3F = param_3` (value passed
  in). Not a single bottleneck — it is one of many writers.
- **Phase selector `0x40003BA9` has exactly ONE writer**: `0x0B165E` in
  `FUN_000B165A` (another `DAT_40003BA9 = in_r0` param-commit). Measured live:
  engine off = 0x01, running = 0x03. It selects which supervisor branch runs.
- Climbing callers (`32_hooksite.py`) hits the sweep boundary (`0x6C2B8`, no
  callers) with **zero returning periodic dispatch** — same fallthrough-web
  structure as the RS region. So there is **no single clean post-tick hook** at
  the supervisor level that covers all 20 writers.

## Intercept options, honestly ranked

### Option 1 — hook the two 4-byte `e_stb r0,0x11f(r29)` writers only
Only 2 of the ~20 stores use the wide `e_stb rX,0x11f(r29)` form (at `0x6B240`,
`0x6B1EE` in `FUN_0006B184`); the rest are 2-byte `se_stb rX,0x3(r6)` off a
+3 base pointer. Hooking is uneven and would miss most paths. **Rejected** —
partial coverage is exactly what produced the dangerous half-states this session.

### Option 2 — a consumer-side remap (mirror the PwPck approach)  ★ preferred
Do NOT touch the 20 producers. Instead hook the handful of RS-relevant *readers*
of `0x40002E3F` and feed them 1 instead of 7 when armed — the same single-store
pattern that worked cleanly for PwPck. The RS machines read ign-code at a small
number of sites (`APP_rs_machineA` 0xACD60, session-clock, `FUN_000AD26C`
teardown 4 sites). Remapping the value *these* readers see, while leaving the
cluster/IPC copy truthful, avoids the 20-writer problem and avoids lying to the
154 unrelated consumers. Needs: enumerate the RS-module ign readers (like
run_lock §5.2.2 did for PwPck) and hook each with a gated 7→1.
⚠ but §7.15 showed the teardown reads BOTH ign AND PwPck as the pair
`ign==7 && PwPck==5`; with the PwPck remap already forcing 8, that pair is
already broken, so the teardown may already be satisfied. **This interacts with
the PwPck build and must be simulated before flashing.**

### Option 3 — drive the phase selector `0x40003BA9` (single writer)  ★ investigate
`0x40003BA9` is the one-writer lever that steers the supervisor. If forcing it
(or its input `in_r0` at `0x0B165A`) moves the supervisor into the branch that
emits ign=1 legitimately, that is the cleanest possible intercept — one gated
hook at `0x0B165E`, all downstream ign writers then naturally emit the RS value.
Unknown: whether the running engine's other preconditions allow that branch.
Needs a decode of `FUN_000B165A`'s branch conditions + a bench read of the
selector across button transitions.

## Point 2 result — decode of FUN_000B165A + the ign=1 branch (DONE)

`FUN_000B165A` is only a **param-commit + RS-timer** routine:
`DAT_40003BA9 = (char)in_r0` then it services RS run/crank timers
(`r26+0xC0/0xC4`, gated on `*(r30+0x11f)==6`, i.e. ign==6). It does NOT choose
the ign value — it just stores the selector byte passed by its caller and never
emits ign=1 itself. So the selector is a **caller-supplied argument**, not a
self-derived state.

**Where ign=1 is actually born** (exactly 2 stores, identical guard), inside the
dispatcher `FUN_0006A7AE`:
```
uVar6 = *(r31+0x48) >> 0xD & 7      // RS-machine state field (power ctx r31)
if (uVar6 == 0) {                   // RS machine IDLE
    if (DAT_40003BA9 == 0)          // phase selector == 0
        if (*r28 - 2 < 2)           // decoded button input in {2,3}
            *(r29+0x11f) = 1;       // ign-code = 1   <-- genuine-RS value
            *(r29+0x121) = 1;       //   mirror = 1
}
```
Selector→ign table in the `uVar6 == 1` branch (RS phase active):
selector `<2` → ign **3**, `==2` → ign **7**, `>=3` → ign **6**.

Distinct ign literals emitted across the cluster: 0(x2) 1(x2) 2(x10) 3(x2)
4(x4) 5(x2) 6(x13) 7(x22) 9(x11).

### Verdict on Option 3 (drive the selector) — INSUFFICIENT ALONE
ign=1 is triple-gated: **uVar6==0 (RS idle) AND selector==0 AND button r28∈{2,3}**.
Live measurement during running engine: selector = **3** and uVar6 ≠ 0 (engine
turning under the button). Forcing only `0x40003BA9`→0 will NOT reach ign=1,
because the RS-state field `*(r31+0x48)>>0xD&7` is not idle and the button decode
r28 may not be in {2,3}. The selector is necessary but not sufficient — same
shape of trap as the PwPck-only attempt.

### Revised cleanest intercept
The genuine-RS ign=1 store lives at the two `se_stb …,0x3(r6)`/`0x11f(r29)`
sites in `FUN_0006A9A8` (0x6AA00 / 0x6A9FE mirror) and its dispatch twin. Rather
than satisfy three live preconditions on a running engine (which is exactly what
stalled the PCM last time), the safe move is a **gated value-remap at the ign
commit**, mirroring the proven PwPck hook: after the supervisor writes ign, if
armed and ign==7, rewrite BOTH 0x40002E3F and mirror 0x40002E41 to 1. But there
is no single post-tick bottleneck (20 writers, fallthrough web), so this must be
done at the **RS-relevant readers** of ign (Option 2), not the producers.

### Open items feeding the simulator (before any cave)
- Identify `*r28` (decoded button/power-mode input) source cell and its value
  while running — needed to know if the ign=1 branch is even reachable.
- Identify the RS-state field `*(r31+0x48)>>0xD&7` backing cell; read it live
  across off/RS/run so the simulator models uVar6.
- Enumerate RS-module readers of 0x40002E3F (Option 2 hook set).

## Recommended next step (no build yet)
1. Enumerate the RS-module readers of `0x40002E3F` (reuse `10_refs.py` output:
   readers in `0xAC..0xAF` region) and confirm the exact compare sites.
2. Decode `FUN_000B165A` fully to learn what input drives `0x40003BA9` to each
   phase — test Option 3 feasibility.
3. Build a **simulation** (like `verify.py`) over {ign, PwPck, selector} that
   predicts latch/teardown BEFORE any cave, because §7.24 proved a wrong guess
   here stalls the PCM.

## Safety carry-over (hard rule from this session)
Forcing the RS verdict on a running engine touched the PCM power relay and
stalled the engine (`live_state_maps.md`). Any ign-code cave MUST be simulated
against the teardown machine `FUN_000AD26C` first, ship default-OFF behind the
32-bit magic gate, and provide disarm + the firmware cancel path.
