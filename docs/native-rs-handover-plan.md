# Handover-to-native-RS build — planned sequence

> ## ✅ MEASURED ON THE VEHICLE 2026-09-22 — read `vehicle_session_rs_seq.md` first
>
> - **Item 1 CONFIRMED:** the verdict fires and `PwPck` reaches 8. Native RS restarts a
>   stopped engine. The design's last step works.
> - **Item 6 CONFIRMED**, with a caveat (measured ~3 min after shutdown, not seconds).
> - **§3's "two commands differing in bit 4" is REFUTED.** Bit 4 is part of the rolling
>   counter and toggles within one held press. **One** enum-8 command, held across
>   successive frames with a varying counter, walks `8 → 2 → 3 → verdict`.
> - **NEW CONSTRAINT: state 8 expires 3.000 s** after the LOCK arms it (3 measurements).
>   The RS command must be published inside that window.
> - **NEW load-bearing unknown:** whether a cave publishing a *constant* code advances the
>   machine at all, or whether the counter must vary across frames. The publish cave should
>   vary it, as the RFA does.
>
> Sections 3 and 5 below are superseded where they conflict with the above.

Target `JV6T-14C094-AD`. Successor to `pseudo-rs-retained-run.md`. **Nothing here is built
or flashed yet.** This is the design under review.

Design change requested by the operator: run the proven sequence only as far as **locking
the doors**, do **not** hold any physical outputs, let the engine **die** at ignition-off,
then **trigger native remote start** and let the OEM own the restart.

Supporting analysis: `rs_seq_state_poke.md` (why the press machine is driven, not poked).

---

## 1. Why this is much smaller than the retained-run build

Almost every complicated part of the old build existed to sustain an unsupported state —
engine running while BCM ignition is Off. Letting the engine die deletes that whole class
of problem:

| Old component | Fate | Reason |
|---|---|---|
| ignition/fuel latch hold `0x452A8` (`OR 0x44`) | **dropped** | we want the engine to stop |
| PCM power hold `0x42F54` (`r4 = 1`) | **dropped** | same |
| SCL-local mode hold ×3 (`0xB3262/0xB34AA/0xB363C`) | **dropped** | engine-dies-at-ignition-off is the *normal* case; the SCL supervisor is never asked for an unsupported combination. Native RS performs its own column handoff. |
| `0x150` shutdown suppression ×2 | **dropped** | we *want* the shutdown command to go out |
| `PwPck` 5→8 commit `0x49842` | **dropped** | the PCM will genuinely report 8 after a real remote start |
| pseudo MS-CAN presentation (`0x080`, `0x3A0`) | **dropped** | native RS produces the real presentation itself |
| prehold confirmation (20 ticks, both hooks) | **dropped** | nothing to confirm; no holds exist |
| engine-liveness watchdog (15.2) | **dropped** | its purpose was preventing an overnight drain from stuck holds |
| §15.6 `APP_periodic_mode` open question | **moot** | it only mattered for releasing the flip-flop holds |

That last row matters: the unresolved mode-0/mode-1 question that blocked the old build
from being called safe **disappears entirely**, because no flip-flop is ever latched ON.

Retained: PD13 door synthesis, RFA publish cave, arm/exit controller, setup deadline.
Plus, per operator: the lockless-RS convenience patch and ACC-FIX.

---

## 2. ⚠ COLLISION — lockless-RS rewrites the exact arm this sequence uses

`323_lockless_rs_sites.py` places both lockless-RS edits inside **`caseD_6`** — state 6,
the LOCK arm this new sequence depends on:

```text
caseD_6:
  000ADF5E  se_lhz r0,0x2(r4)     <<< lockless-RS HOOK (enum 8 remapped to compare as 1)
  000ADF60  se_andi r0,0xf
  000ADF62  se_cmpi r0,0x1
  ...
  000ADF88  e_stb r7,0x7f(r5)     ; store fob ID
  000ADF92  se_li r0,0x7          <<< lockless-RS DIRECT EDIT -> se_li r0,0x2
  000ADF94  e_rlwimi r6,r0,0xc,0x10,0x13   ; state := that value
```

`0x000ADF92` is the **common** store for that arm. The direct edit is not conditional on
the command being enum 8 — so with the lockless patch installed, a **genuine LOCK press
also lands in state 2 instead of state 7**.

This is already true of the currently shipped build; it is not new breakage. But it means
the sequence below has **two different shapes** depending on whether lockless-RS is kept,
and the operator asked to keep it.

### State path WITHOUT lockless-RS (stock arm)

```text
6 --LOCK(enum1)--> 7 --bit4=0 + fob--> 8 --enum8--> 2 --bit4=0 + fob--> 3 --enum8+bit4--> VERDICT
```

### State path WITH lockless-RS kept (what we will actually build against)

```text
6 --LOCK(enum1)--> 2 --bit4=0 + fob--> 3 --enum8 + bit4=1 + fob--> VERDICT
```

Keeping the patch makes the sequence **shorter**, not longer. That is a convenient
accident, not a design intent, and it couples this build to the convenience patch.

### A consequence that must be measured, not assumed

Case 2's arm does **not** test the command enum:

```c
case 2:
  if (validity==1 && (cmd>>4 & 1)==0 && incoming_fob == stored_fob) { state := 3; }
```

So once the fob ID is stored, **any** resident command with bit 4 clear and a matching fob
advances 2 → 3 — including the LOCK `0x41` itself, and including the `0x00` release the
existing cave already publishes. The machine may therefore arrive at state 3 on its own,
before we ask for anything.

> ⚠ **OPEN.** That is a static reading. Whether 2 → 3 self-advances on the next machine
> pass, and how long state 3 survives before `APP_rs_seq_cancel` reclaims it, is
> **not measured**. The build must therefore *verify* the state rather than assume it —
> see phase 5. Do not design a fixed-delay sequence around the optimistic reading.

---

## 3. The planned sequence

Entry condition is unchanged from the proven build: engine already running under the
physical key. Nothing here ever starts an engine that was not already running, until the
OEM's own remote start does it.

```text
 0  engine running, key taken outside
 1  physical LOCK pressed  ..................  ARM (predicates below)
 2  driver door synthesized open  ...........  PD13 sample inverted, 4x 0x080 periods
 3  driver door synthesized closed  .........  PD13 restored,        5x 0x080 periods
 4  native RFA LOCK + release published  ....  d7 = 0x41 then 0x00  -> DOORS LOCK
 5  ignition allowed to go Off naturally  ...  no suppression, no holds -> ENGINE DIES
 6  wait for a settled, verified Off state  ..  see 3.3
 7  publish RS command enum 8, bit4 = 1  .....  d7 = 0x18            -> VERDICT = 1
 8  OEM native remote start runs the engine  .  BCM owns it; our state clears
```

Steps 1–4 are byte-for-byte the proven path from the existing build. Steps 5–8 replace the
entire retained-run/pseudo-RS half.

### 3.1 Arm predicates (unchanged, all retained)

| Predicate | Required |
|---|---|
| authenticated physical RFA command | LOCK |
| passive key location | outside |
| engine | running |
| internal BCM ignition | `>= 6` |
| internal `PwPck` | `== 5` |
| selector in Park (`0x0D0` high nibble) | `== 0` |
| Park validity bit (`0x0D0` d0 `0x10`) | set |
| trigger fob | dynamic `PKeyId` captured from the real request |

The Park validity gate stays exactly as reasoned in §15.1 of the old document: Park is
enum 0, so without the update bit a never-received frame reads as Park and the interlock
would fail *open*.

### 3.2 What happens at ignition-off now

No `0x150` suppression, so the OEM shutdown command goes out normally. No output holds, so
the flip-flop is never forced. The engine stops exactly as it does on any ordinary key-off.
This is the OEM path, unmodified — which is the entire safety argument for this redesign.

### 3.3 Settling before firing RS (the part that needs care)

Native remote start will refuse, or worse behave unpredictably, if asked while the module
still believes the engine is running. Before publishing the RS command the controller must
observe, on the periodic hook:

- internal ignition `< 6`;
- the `0x090` 13-bit rpm field `== 0` (engine genuinely stopped, not merely commanded);
- `APP_rs_seq_machine` state **read back** as the expected value, not assumed;
- a settle budget in controller ticks before the attempt, and a deadline after it.

> ⚠ The controller tick period is **still unmeasured** (old document §15.5). Every budget
> here is in *ticks*, and no tick count may be quoted as a duration until that is measured
> with `peek`.

### 3.4 Fail-closed behavior

Any failed predicate, any deadline, or a verdict that does not appear clears all state and
returns the module to pure OEM behavior. Because there are no holds, the failure mode of
this build is simply **"the car locked and shut down normally, and did not restart"** —
which is materially safer than the old build's worst case.

---

## 4. Modification map (planned)

| Component | Hook | Status |
|---|---|---|
| periodic TX walker | `0xFC440` | **kept, simplified** — arm/exit, door clock; pseudo presentation and `0x150` gate removed |
| controller | `0x40518` | **kept, rewritten** — settle/verify/fire state machine, deadlines |
| RFA RX publish | `0x48C6E` | **kept, extended** — adds the enum-8/bit-4 publish |
| PD13 input | `0x50736` | **kept unchanged** |
| single TX packer | `0xFC2C2` | kept only as the second ACC-FIX host |
| lockless native RS | `0xADF5E` + direct `0xADF92` | **kept** (operator) — see §2 |
| ACC-FIX `0x030` remap | both TX caves | **kept** (operator) |
| ignition/fuel latch | `0x452A8` | **REMOVED** |
| PCM power HAL | `0x42F54` | **REMOVED** |
| SCL views ×3 | `0xB3262/0xB34AA/0xB363C` | **REMOVED** |
| `PwPck` commit | `0x49842` | **REMOVED** |

Four OEM hook sites return to stock. Every removal is a reduction in blast radius.

---

## 5. What is NOT established (carry into the build)

1. **That publishing enum 8 with bit 4 set produces the verdict.** The static path is read;
   the run has not been made. This is the load-bearing unknown of the whole design.
2. **The validity bytes** `(&UNK_ffff95e1)[param_4]` / `...95e2` gate every accepting arm.
   Which cells these are, and whether the existing event-flag writes already satisfy them,
   must be resolved before the cave is written.
3. **Whether state 2 self-advances to 3**, and how long state 3 lives before
   `APP_rs_seq_cancel` — §2.
4. **The cadence of `FUN_000aeaee`**, which unconditionally clears the state nibble
   (`rs_seq_state_poke.md` §3).
5. **The controller tick period** — unmeasured since the previous build.
6. **Whether native RS will start a just-stopped engine** without an intervening settle
   the firmware enforces on its own. No capture in this repo covers stop-then-immediately-RS.

Items 1–3 should be settled with `peek` on the vehicle before a VBF is built, not after.
Per `AGENTS.md` §8 none of this may be called validated on static analysis alone.
