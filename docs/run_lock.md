# `run-lock` — put an ALREADY RUNNING engine into a remote-start session on a LOCK press

**Status: research + design. Nothing built, nothing flashed.**

> **Confirmed working steps are collected in [`success_path.md`](success_path.md)** — that
> file holds *only* what has been made to work on the vehicle. This file keeps the full
> record including failures, retractions and open questions.

## TL;DR — CONCLUSION after vehicle testing and static analysis (§7.5–§7.15)

★★★★ **SUPERSEDED BY §7.23 — RUN-LOCK LOOKS ACHIEVABLE.** Forcing the RS verdict
(`0x40002F7A = 1` + dirty `0x40003FFB`) made the BCM enter a **genuine remote-start session**
on the vehicle: latch bit 7 set, `PwPck = 8`, PCM powered, run timer counting the 15-minute
budget, turn-signal acknowledgement. **§7.14's "immobiliser / PATS" framing is retracted** and
the "close this work" recommendation below is **withdrawn**. Read §7.20–§7.23 for the current
state.

★★★ **SUSPENDED — see §7.16.** The recommendation below rests on §7.14's reading of
`0x0A9490` as an immobiliser gate, but `vehicle_session_1.md` §15.3 identifies the *same
site* as **stage 0 of the genuine remote-start sequence**. Until that conflict is resolved,
treat the conclusion as provisional.

★★★ **Run-lock as specified is NOT achievable on this firmware. Recommend closing this line
of work.** The BCM refuses to hold a remote-start session on a key-started engine by
*consistent design*, re-checked at three independent layers:

| layer | test | §|
|---|---|---|
| **entry** — machine A | `T = 3` exits when `ign > 5` | §7.10 |
| **authorisation** — session-latch guard | needs `ign <= 1`; bit 7 is the immobiliser's | §7.11, §7.14 |
| **output** — `FUN_000AD26C` | four separate `ign == 7 && PwPck == 5` tests → exit/teardown | §7.15 |

`ign == 7 && PwPck == 5` is the firmware's encoding of "engine running under the key" (both
measured live, §7.2). A cave would have to defeat all three layers — one of which is the
**immobiliser interlock**, a vehicle security boundary, not a feature gate.

**Do not build the §4 cave.** Its target (`0x0AEE2C`, latch bit 6) only *announces* a
session: bit 6's two consumers set a status bitfield and nothing else (§7.13).

**What IS proven achievable** (and could support a narrower feature without touching PATS):
- LOCK + key-outside detection, exact on this module — `0x4000091F`, `0x40000919` b7 (§7.4)
- individual RS outputs drivable: PCM power relay, horn, AD888 run timer, cluster (§7.8, §7.12)
- the flashed `peek-rstrigger.VBF` is a working research instrument; its guard and machine-A
  regions are byte-identical to OEM, which is why none of this needed a reflash

Such a feature would **not** keep the engine running after the key leaves.

**Retracted during this work:** key-outside bit is *not* stripped (§7.3, my stale read); the
PCM power-up and horn chirp were *my pokes*, not a genuine RS action (§7.12); the attempt
lockout was *not* the blocker (§7.12); bit 7 is *not* a generic run-hold switch (§7.14, my
fallthrough trace across unswept code).

<details>
<summary>Earlier TL;DR (superseded, kept for the record)</summary>

★ **The design target changed in §7.13: we were aiming at the wrong bit.**
`0x40003CB0` is a byte of independent flags. **Bit 6 only REPORTS** a remote start (its two
consumers do nothing but set a status bitfield — no pad, no relay, no ignition). **Bit 7 is
the run-hold flag**: while it is clear, `FUN_000AD26C` actively clears the crank output
every tick. Bit 7 has exactly **one setter image-wide, `0x0A9490`**.

⇒ The §4 cave design, which targets the bit-6 entry at `0x0AEE2C`, would have made the BCM
*announce* a remote start while holding nothing. **Do not build it.**

**The blocker for bit 6 is identified and is not tunable from RAM.** The session-entry block
`0x0AEE2C` was **never reached once** — from ignition-off, ignition-on or engine-running,
under every combination of pokes.

| lever | what it moves | opens session? |
|---|---|---|
| `PwPck = 8` | AD888 run-timer state 2→3, cluster "buckle up" | no |
| `F91 = 1` | machine A `T: 2→1`, 20 s timer runs | no |
| `C1E` b3 + `CB1` b7 | **PCM power relay** (574 × `0x280`) | no |
| `CE5` b5 | **horn** | no |
| three gate bits at once | `S: 1→2`, self-held by `CB5` b3 | no |

Two independent guards refuse, both keyed to the same cell:
`0x40002E3F` — session latch needs `<= 1`, machine A's `T=3` exits when `> 5`.

The currently flashed `JV6T-14C094-AD_peek-rstrigger.VBF` contains **no** guard edit — its
guard and machine-A regions are byte-identical to OEM; it is a research instrument
(peek/poke/seq), which is why all of this was measurable without reflashing.

**Next step:** superseded — see the conclusion above.

</details>

Goal (stated by the operator): the engine is running, the driver gets out carrying the
passive key and presses **LOCK** on the fob — the car locks **and** the BCM moves the
already-running engine into remote-start mode, i.e. it keeps holding ignition itself,
exactly as it would after a normal remote start.

Trigger chosen by the operator: **any** LOCK press, conditional on
"engine running **and** key outside the cabin". Both conditions already have
vehicle-proven sources in `docs/rke-lock.md` §2 — the same gate the shipped
`rke-lock` uses.

---

## 1. Why this is NOT the same problem as `remote_start.md`

All previous work stalled on stages **3–5** of machine A (ignition → prime → crank),
and on the engine firing on residual rail pressure and starving in 1–2 s
(`vehicle_session_1.md` §15.4, §14.10).

Here **the engine is already running, ignition is already on, PATS has already passed,
and the fuel rail is pressurised.** Stages 3, 4 and 5 are not needed at all. The problem
reduces to one thing: make the firmware **believe an RS session is in progress** and hold
that state — i.e. stages **0, 1 and 7+ (the run phase)**, not the starting stages.

That is a fundamentally more reachable target than what previously failed.

⚠ One constraint still holds and cannot be worked around by writing a bit: the relay
cells have a **live driver** and are rewritten every tick (`§15.5`: "you cannot poke a
cell that has a live driver"). Holding ignition after the key leaves is only possible if
**the state machine itself** holds the state — not our cave.

---

## 2. NEW — the stage-1 arm is fully decoded (a)

Instrument: `work/rs-trigger/450_stage1_arm.py`, log `work/rs-trigger/logs/450.out`.
Project `ghidra_proj_fullflash` / `BCM_OwnerFlash`, read-only.

**POSITIVE CONTROL PASSED** (rules 9/17): the script also disassembles the announce pair
at `0x058568..0x05856E` documented in `vehicle_session_1.md` §10.1, and reproduces it
byte for byte:

```
0x00058568  2C80        se_bmaski r0,0x8
0x0005856A  341E0051    e_stb r0,0x51(r30)     ; 0x40003F53 = 0xFF
0x0005856E  5C7F0082    e_sth r3,0x82(r31)     ; 0x40002DA2 = code
```

The control covers the same address range and the same instruction form as the subject,
so the result below is a real reading rather than an artefact.

Base: `r30 = 0x400095EC` (`e_lis r30,0x4001` + `e_add16i r30,r30,-0x6a14` at
`0x0AE8E2`/`0x0AE8E6`) — a third independent confirmation of the base from
`bench_session_4.md` §8.

### 2.1 The actual stage-1 code

Field `F = (0x40009678 >> 9) & 3`, counter `C = 0x40009675` (byte 1 of word
`0x40009674`), gate `APP_rs_gate_word = 0x40009680`.

```c
if (F == 1) {                                      // 0x0AE922
    if (VOL_test_and_clear_dirty(&0x40003FF1, 2) == 1) {
        F = 2;                                     // e_rlwimi r7,r0,9,0x15,0x16
        gate |= 0x800000;                          // se_bseti r0,0x8  -> bit 23
        goto SECOND;                               // falls through into 0x0AE958
    }
} else if (F == 2 && C < 0x32) {                   // 0x0AE94E
SECOND:                                            // 0x0AE958
    if (VOL_test_and_clear_dirty(&0x40003FF1, 2) == 1)  C = 0;
    else                                                C += 10;
} else {                                           // 0x0AE976
    F = 1;
    gate &= ~0x800000;                             // se_bclri r0,0x8 — CLEARS bit 23
    C = 0;
}
```

### 2.2 ⚠ THIS INVERTS §14.5's CONCLUSION — and explains §15.13

The **hold condition for gate bit 23** follows directly from the code:

| C | what happens |
|---|---|
| `C < 0x32` | `F` stays 2, bit 23 **holds** |
| `C >= 0x32` | `F` resets to 1, bit 23 is **cleared** |

`C` grows by **+10 per tick** and is zeroed **only** on a tick where the announce flag is
dirty. At the measured 100 ticks/s (`§14.1`) that means:

> **bit 23 survives at most 5 ticks ≈ 50 ms after the last announce.**
> To hold it, the announce must repeat more often than every 4 ticks (≈40 ms).

Two corrections to already-recorded conclusions follow:

1. **§14.5 reads the counter backwards.** There, "armed continuously → counter pinned at
   [0]" is written up as a defect ("our own cave was the blocker") and reaching `0x32` as
   success ("reaches 0x32 ✓"). Per the code it is exactly the opposite: `C = 0` **is** the
   held RS session, and `C = 0x32` is its **teardown**. The §14.5 "fix" (assert the
   announce only on the first tick of an arming) is guaranteed to drop bit 23 after 50 ms.
2. **§15.13's "gate bit23 never rose" is probably a sampling artefact.** 14 single edges
   give 14 windows of ~50 ms; a peek sampler at ~13 Hz (period ~77 ms) is not structurally
   obliged to catch any of them. Same class of error as `bench_session_4.md` §4.4, where
   the wire caught 60 ms pulses that peek missed.
   ⚠ This is **not** proof that bit 23 did rise — it is proof that **the test performed
   could not tell the difference**, i.e. the result is INCONCLUSIVE, not negative
   (rule 27).

**Falsifiable prediction** (rule 11): if the announce is held at ≥25 Hz, then `C` stays in
`[0,10,20]`, `F` reads 2, and gate bit 23 reads 1 at **any** sampling rate. If `C` still
reaches `0x32` under a held announce, my reading of the code is wrong and must be revised
before anything is built.

⚠ **No existing artifact can test this prediction**: the currently flashed build
`8db67da2…` contains the §14.5 "fix" and asserts the announce once per arming, while
re-arming `0xDE5C` over the bus at 10 Hz (100 ms period) is by definition slower than the
50 ms window. A new cave with per-tick hold is required.

---

## 3. What else is visible in the same function (design input)

`FUN_000AE8DC` contains **three** state machines back to back; their fields, read from the
same listing, are below.

**Top-level machine** `T = 0x40009678 >> 29`:

| T | transition condition | result |
|---|---|---|
| 0 | — | `T := 4` |
| 1 | `PwPck_D_Stat == 8` **and** gate bit 23 | `T := 2`, gate `&= ~0x100000` |
| 1 | else: `0x40009654 < 0x40009618` | timer `+= 10` |
| 1 | else timer expired | `T := 3`, gate `\|= 0x100000` |
| 2 | `0x40002F91 == 1` **and** `0x40001E60` bit 30 | `T := 1`, timer `:= 0` |
| 3 | (`0x40003CB1` b7 = 0 **and** relay-B b3 = 0) **or** `0x40002E3F > 5` | `T := 2` |
| 4 | `DAT_000081F3 == 2` (ROM constant, already satisfied) | `T := 2` |

This is exactly the dead end described in §14.10: `T` sits at 2 and only leaves for 1 when
`0x40002F91 == 1` — and `T == 1` is precisely the phase where `PwPck_D_Stat == 8`
**together with** gate bit 23 produces progress. With the **engine running**,
`PwPck_D_Stat` should be at its running value on its own — but that must be measured on
the vehicle, not assumed.

**Inner machine** `I = (0x4000967C >> 24) & 3`: state 2 is the teardown (clears
`0x40003CB1` b7 and relay-B b3, writes `0x40002F91 = 2`); state 3 is the large arm block
that sets `APP_rs_gate_word |= 0x20003860`, fields `0x40009678 |= 0x78042`, and starts the
attempt counter.

**Session machine** `S = (0x4000967C >> 18) & 3`: its accept branch does

```c
0x4000967C = (… | 0x80000);        // S := 2
APP_rs_session_latch |= 0x40;      // 0x40003CB0 bit 6
0x40003E74 = 0xFF;                 // dirty -> TX, announced on the bus
APP_rs_gate_word &= ~0x8000;
```

while the else branch **clears** `0x40003CB0` bit 6. So **bit 6 of the session latch is
"RS session active" as broadcast outward**, and it is distinct from bit 7 (stage 0). For
run-lock this is the primary observable of success.

---

## 4. `run-lock` — proposed design

### 4.1 Trigger (all vehicle-proven already, `rke-lock.md` §2)

| condition | source | proven |
|---|---|---|
| LOCK pressed | MS `0x100` d7 bit0, RX image `0x4000091F` | yes, `rke-lock` v6 |
| key outside cabin | MS `0x100` d1 bit7, `0x40000919` | yes, `rke-lock` v6 |
| engine running | **see §5, open question** | no |

Latch on the press edge and release on button release — the same latch scheme as
`rke-lock` (`0x40011001`), with its own scratch byte, not reusing anyone else's.

### 4.1.1 TWO distinct dirty flags, both consumed in one tick (a)

Decompiling `APP_rs_announce_consumer` @ `0x0AEEC6` (log `450.out:653`) shows a **direct
call edge** `APP_rs_announce_consumer → FUN_000AE8DC` (`450.out:706`). This ties the
stage-1 tick to the consumer's tick — i.e. to the measured 100 ticks/s (§14.1) — and
corroborates the 50 ms window of §2.2 by an independent route.

Within one tick, **two different** cells are consumed, in a fixed order:

```c
APP_rs_announce_consumer:
    0x4000968B = VOL_test_and_clear_dirty(&APP_rke_code_valid /* 0x40003F53 */, 2);
    ...
    FUN_000AE8DC();          // inside: VOL_test_and_clear_dirty(&0x40003FF1, 2)
```

⚠ Practical consequence for §4.2: **both** cells must be re-asserted every tick.
`0x40003F53` drives the arm flag `0x4000968B` (and onward to bit 27), while the stage-1
counter hangs **solely** on `0x40003FF1`. Asserting one without the other holds half the
chain — precisely the asymmetry the §14 cave had.

Incidentally this explains one of the "six pre-satisfied blockers" of §15.8:
`DAT_40002E51` is tested here for **all six low bits at once** (`0x3F`), which is why it
reads `0x3F` at rest.

### 4.2 Action

Not "write the mode" but **hold the announce per tick** while the conditions hold:

```
if (LOCK latch armed) and (key outside) and (engine running):
        0x40003F53 = 0xFF          ; announce byte (rule from §10.1)
        0x40002DA2 = 0x1818        ; enum 8 + bit d7b4, value from §14
        0x40003FF1 = 0xFF          ; Volcano dirty, index 2
   → every tick, not once (§2.2)
```

This holds `F = 2` and gate bit 23, which is the input condition for the `T: 1 → 2`
transition together with `PwPck_D_Stat == 8`.

The hook already exists: `0x0628FC` (the per-tick `e_bl` to `APP_rs_announce_consumer`,
OEM `7804C5CB`), the same one used by the seq cave of build `9aff2177…`. No new hook is
needed.

### 4.3 What NOT to do

- Do not write `0x40003CB1` / `0x40003C1E` (the relays) directly — they have a live
  driver, §15.5. The machine must set them itself.
- Do not write `APP_power_mode = 4` — refuted on the vehicle as a discriminator
  (`remote_start.md` §3, `vehicle_session_1.md` §3).
- Do not assert the announce "once per arming" — §2.2.

---

## 5. Open questions to close BEFORE building

1. **What counts as "engine running" inside the BCM.** `0x3A` d4 bit7 is an
   engine-running indicator common to both start methods (`remote_start.md` §2), which
   makes it **suitable** here (we want "engine running", not "this was a remote start"),
   but its RAM source has not been derived yet. The alternative is
   `RXsig_PwPck_D_Stat`, which the top-level machine already reads.
2. **The value of `RXsig_PwPck_D_Stat` with the engine running.** The top-level machine
   requires `== 8`. If it is not 8 with the engine running, the whole §4.2 scheme fails
   and the design must change.

   **RESOLVED STATICALLY (`462`, control PASSED):** the cell is **`0x40002F5A`**,
   171 references, 170 compares, literal set `{0..8}` (a dense enum, not a flag).
   Control: `APP_rke_command_code` yields exactly `{0,1,8}`, matching the documented
   LOCK/UNLOCK/RemoteStart enum — so the compare extraction is calibrated against known
   truth.

   ⚠ A significant share of the readers are in **unswept blocks** (`0x0DB5xx`–`0x0DB9xx`,
   eight consecutive). Reference scans are blind there (rule 44); do not conclude "X does
   not read PwPck" from references alone.

   ⚠ **Correction to earlier text: "settles with one peek read" was too optimistic.**
   `vehicle_session_1.md` §14.4 already caught this very cell holding a **stale decoded
   value**: it read `0x01` while the PCM was unpowered and `0x280` was absent from the
   bus. A single read cannot separate a live value from a stale one. The correct test
   needs a **liveness control**:

   ```bash
   # 1. control: the PCM really is transmitting
   candump -ta can0,280:7FF & sleep 3; kill %1      # frames must be present
   # 2. only now is the value meaningful
   python3 work/bench/peek_read.py read 40002F58    # byte +2 = 0x40002F5A
   ```

   Without `0x280` present the result is INCONCLUSIVE, not a measurement.
   **RESOLVED FROM CAPTURES — AND IT BREAKS THE §4.2 DESIGN (a).**
   No vehicle trip was needed: §14.4 binds this cell to HS `0x280` d4 & 0xF, and
   engine-running captures already exist. Measured:

   | capture | `0x280` frames | `PwPck = d4 & 0xF` |
   |---|---|---|
   | **key start, engine running** (`hscan_running_still.log`) | 1855 | **`5` — 1855/1855** |
   | remote start run 2 | 515 | `8` dominant (`1→2→4→8→9` sequence) |
   | remote start run 1 | 752 | `8` dominant |
   | independent capture (`CANBus/hscan_remotestart.log`) | 2652 | `8` for 2251, then **`5`** after 68.4 s |

   ⇒ **`PwPck == 8` is "running under remote start"; `PwPck == 5` is "running
   normally".** The fourth capture is decisive on its own: it shows `8 → 5` at
   t+68.4 s, i.e. the transition from an RS run to a normal run, in one file.

   The top-level machine advances `T: 1 → 2` ("run confirmed") only when
   `PwPck == 8` **and** gate bit 23. With a key start the PCM reports `5`, so
   **that transition can never fire** and the RS session cannot sustain itself —
   which is precisely what run-lock needs it to do.

   `0x280` is a PCM transmit (§14.4: it vanishes when the PCM is unpowered), so
   **the BCM cannot make the PCM report 8.** Holding the announce (§4.2) is
   therefore necessary but *not sufficient* on a key-started engine.

   ### 5.2.1 The surgical fix site (`470`, control PASSED)

   A blanket rewrite of `0x40002F5A` is the wrong tool: 171 references,
   **17 inside the RS module and 154 elsewhere**. Changing the cell globally
   changes what the whole BCM believes about powertrain state.

   The RS module's own "run confirmed" read is a single site:

   ```
   0x0AE9B4  FUN_000AE958   e_lbz  r0,0x23A(r29)     ; PwPck
   0x0AE9B8                 se_cmpi r0,0x8           ; <-- the 8-only test
   0x0AE9BA                 se_bne  cr0,0x000AE9C4
   0x0AE9BC                 e_lwz  r0,0x94(r30)      ; gate word
   0x0AE9C0                 se_btsti r0,0x8          ; gate bit 23
   ```

   Accepting `5` as well as `8` at this one compare would let a key-started
   engine satisfy the run-confirmed transition, leaving all 154 other consumers
   untouched. Note the firmware already treats `5` as a valid running state
   elsewhere in the same module (`0x0AD342`, `0x0AD41A`, `0x0AD496` all test
   `== 5`; `0x0AECC8`, `0x0ADDC2`, `0x0AD82C` accept the range 5..7), so this is
   not an invented value — it is the value the rest of the code already uses for
   a normal run.

   ⚠ Still unproven: that `T: 1 → 2` is the *only* gate keeping a key-started
   engine out of the RS session. There are 16 other PwPck reads in the module and
   several test `== 8`; some may also need to accept 5. Enumerate them before
   building, and expect an iterative bring-up rather than a single edit.

   ### 5.2.2 All 17 in-module reads, classified by FUNCTION (a)

   `470` + decompiles of `FUN_000AD888` / `FUN_000AD298` (`471`). Classifying by
   the literal alone is **unsafe** — the polarity of the branch decides whether
   accepting 5 helps or breaks the feature.

   **Already accept 5 — no edit needed (8 sites):** `0x0AD342`, `0x0AD41A`,
   `0x0AD496`, `0x0AF9F2` test `== 5` explicitly; `0x0AD82C`, `0x0ADDC2`,
   `0x0AECC8`, `0x0AF7C4` use a `subi 5 / cmpli` range that already covers it.
   This is the strongest evidence that 5 is the firmware's own "normal run"
   value, not a value we are inventing.

   **`FUN_000AD888` is the RUN-DURATION TIMER** — the function that actually
   keeps the engine running, and therefore the heart of run-lock:

   ```c
   state = (r0 >> 0x14) & 3;
   state 1: if (cfg == 2 && PwPck != 8)      -> TEAR DOWN, go to state 2
   state 2: if (PwPck == 8 && gate bit23)    -> ARM the run budget
                r31[2] = ((cfg & 0xC) >> 2 * 5 + 5) * 60000;   // 5/10/15/20 MIN
   state 3: if (PwPck != 8 || 0x40003CB2 b6) -> STOP and reset
            else                             -> count +10 per tick
   ```

   The budget is the familiar **5/10/15/20-minute remote-start runtime limit**,
   from a config nibble at `+0x272`. A run-lock session would be bounded by the
   same timer.

   **Minimum viable edit set — four sites, each needing the correct polarity:**

   | site | current test | role | required change |
   |---|---|---|---|
   | `0x0AE9B4` | `== 8` | `T: 1→2` run confirmed | also accept 5 |
   | `0x0AD8D2` | `== 8` | timer **ARM** | also accept 5 |
   | `0x0AD91C` | `!= 8` → stop | timer **SUSTAIN** | also accept 5 (inverted sense) |
   | `0x0AD8B0` | `!= 8` → teardown | state-1 teardown | also accept 5 (inverted sense) |

   ⚠ `0x0AD8B0` and `0x0AD91C` are **inverted**: there `== 8` means *leave/stop*.
   Blindly making 5 match at those sites would tear the session down on a normal
   run — the exact opposite of the goal. This is why literal-matching alone is
   not a safe way to choose edit sites.

   **Deliberately NOT edited:**
   - `0x0ACD98`, `0x0ACEFC` — `APP_rs_machineA`, which owns ignition, prime and
     crank (§15.1). With the engine already running we must not re-arm ignition
     or re-enter the crank path.
   - `0x0AD4CE`, `0x0AD502`, `0x0AD522` — enum encoders that *map* PwPck onto an
     internal state value rather than testing a run condition. If 5 must be
     recognised there, the correct change is extending the map, and that needs
     its own analysis first.

3. **`0x40002F91 == 1` and bit 30 of `0x40001E60`** — the input to the `T: 2 → 1`
   transition. Bit 30 is a calibration bit (block `0x40001E60`, `§15.10`); read its value,
   do not assume it.
4. **What happens when the key leaves the cabin with the engine running** — the baseline
   with no intervention at all. Rule: baseline first, stimulus second (§15.8). Six
   "blockers" from the previous session turned out to be satisfied already at rest.

### 5.1 Order of work

All four questions are readable with the **existing** peek/poke service on the already
flashed build `8db67da2…` — no new flash is needed, ~25 ms per cell (`§13`). Only after
that does building the production cave make sense: otherwise we bake into flash an
assumption about `PwPck_D_Stat` that takes a minute to check.

⚠ **But not on the bench for RS behaviour.** The bench unit's RS calibration block differs
from the owner car's flash default — `0x40001E60+0x00` is `0xC1` on the bench versus `0xC0`
in flash (`bench_session_5.md` §8). Bench nulls on any remote-start path are therefore
ambiguous between "state not reached" and "feature not configured on this unit", and must
not be reported as firmware negatives. Read `0x40001E60`+0x20 on the **car** and diff it
three ways (car RAM / flash default / bench RAM) before trusting the bench for this
feature at all.

## 6. Risks

- **`0x40003CE5` bit 5 sounds the horn** (§7.8, measured). Any future probe or cave touching
  this cell is a vehicle-output change, not a state change.
- The risk class is **higher** than `acc-fix` and `rke-lock`: those rewrite a TX mailbox
  byte, whereas this changes what the BCM believes about vehicle power state, which other
  modules consume (`remote_start.md`, final paragraph).
- Holding the engine after the key leaves disables the stock "key gone — shut down"
  behaviour. Test only in open air, on the parking brake, in P.
- All three integrity layers (`sum8`, per-block CRC-16, file CRC-32) are mandatory —
  otherwise the BCM goes into safe mode (AGENTS.md §2 rule 2).

---

## 7. ⚠ THE CAR'S RS CONFIG DIFFERS FROM BOTH THE BENCH AND THE FLASH DEFAULT (a)

Read on the **car** (identity confirmed first — `F18C = 000690014659`, hardware
`F1DT-14F119-EC`, PBL V014; the bench is serial `009640039386`, `DV6T-14C245-FF`, V013 —
same VIN, same app part `JV6T-14C094-AD`, **different module**). Peek acceptance passed on
the car before any reading was trusted.

Three-way diff of the RS calibration block `0x40001E60`+0x20:

| offset | flash default | bench RAM | **CAR RAM** |
|---|---|---|---|
| `+0x00` | `0xC0` | `0xC1` | **`0xE3`** |
| `+0x0D` | `0x75` | `0x79` | `0x79` |
| `+0x1D` | `0x01` | — | `0x00` |
| all others | identical | identical | identical |

```
flash default 0xC0 = 1100 0000
bench RAM     0xC1 = 1100 0001
CAR RAM       0xE3 = 1110 0011      <- bits 0, 1 and 5 set that flash lacks
```

As the 32-bit word `0x40001E60`:

| source | word | bit 30 | **bit 29** |
|---|---|---|---|
| flash default | `0xC003003C` | 1 | **0** |
| bench RAM | `0xC103003C` | 1 | **0** |
| **CAR RAM** | **`0xE303003C`** | 1 | **1** |

**Bit 29 is set only on the car.** §3's `T: 2 → 1` transition tests bit 30 (set
everywhere), but the RS module reads this word in several places, and bit 29 is the
clearest candidate for "remote start enabled in this vehicle's configuration" — the car
has factory remote start, the bench module does not.

⇒ **The operator's warning is confirmed, and is stronger than stated**: the bench differs
from the car *and* from the flash default, in the specific word the RS code consults.
Every bench null on an RS path in `bench_session_5.md` §4.3 is ambiguous between "state not
reached" and "feature not enabled on that module", and none may be called a firmware
negative.

### 7.1 Live car state at the time of reading — engine NOT running

| cell | value | note |
|---|---|---|
| `PwPck` `0x40002F5A` | **9** | not the steady 5 of a key-started run |
| `DAT_40002E3F` | `0x02` | the normal-run pair wants 7 |
| `DAT_40003BA9` | `0x01` | **bench read `0x00`** — satisfied on the car |
| `DAT_400099B4` | `0x00` | |
| top machine `T` | 2 | the documented parked state |
| stage-1 `F` | 1 | the value stage 1 requires, already present |
| counter `C` | `0x00` | |
| gate `0x40009680` | `0x34007FFF` | bit23=0, bit20=0, bit27=0, bit17=0 |
| machine A | 2 | |

**Independent liveness control:** a 6 s capture taken while keeping the module awake gave
11530 frames across 34 IDs, with **`0x280` absent (0 frames)**. Per §14.4 that means the
PCM is unpowered, i.e. **the engine was not running** during this read. These values are
the key-off/accessory baseline, not the engine-running case.

⚠ A bare `candump` immediately before returned **0 frames** — the module was asleep,
exactly the trap recorded in `bench_session_5.md` §6. A silent bus is not evidence of a
quiet vehicle unless something keeps the module awake.

**Still required:** the same reads with the **engine actually running** and `0x280` present
as the control. `DAT_40003BA9 = 0x01` on the car versus `0x00` on the bench already shows
the two modules disagree on a precondition I previously measured as "refusing".

### 7.2 ★ ENGINE-RUNNING SNAPSHOT ON THE CAR (a) — control PASSED

`472_engine_running.py`, engine idling from a key start, fob outside the cabin.
**Control: 28318 frames / 75 IDs with `0x280` present (354 frames)**, so the PCM is
powered and the powertrain cells are live rather than stale (§14.4's trap avoided).
The same script *refused to report* minutes earlier with the engine off — the control
was validated in both directions.

| cell | engine off | **engine running** | meaning |
|---|---|---|---|
| `PwPck` `0x40002F5A` | 9 | **5** | **normal-run value CONFIRMED LIVE** |
| `DAT_40002E3F` | `0x02` | **`0x07`** | the `AD298` pair `PwPck==5 && E3F==7` **holds** |
| `DAT_40003BA9` | `0x01` | `0x03` | bench read `0x00` — bench was misleading |
| gate `0x40009680` | `0x34007FFF` | **`0x34807FFF`** | **bit 23 = 1** |
| stage-1 `F` | 1 | **2** | |
| top `T` / machine A / inner `I` / session `S` | 2/2/2/1 | 2/2/2/1 | unchanged |
| RS config bit 29 / 30 | 1 / 1 | 1 / 1 | RS enabled on this car |

**Two results that change the design, neither predicted:**

1. **Gate bit 23 is already set by the running engine.** §2.2 built an entire design around
   holding the announce per tick to keep bit 23 up across its ~50 ms decay. On a running
   engine the firmware raises it unaided. ⇒ **the per-tick announce hold of §4.2 is probably
   unnecessary for run-lock**, removing the most invasive half of the planned cave.
2. **Stage-1 `F` is already 2**, the state stage 1 advances *into*. Stage 1 has effectively
   already run. Per §2.1, `F==2` persists only while `C < 0x32` and `C` is zeroed only on a
   dirty announce — yet `F` sits at 2, so either normal running refreshes that flag or
   another path maintains `F`. Either way **the state run-lock needs is already present**.

**What still blocks it:** `T` is parked at 2 and leaves for 1 only when
`0x40002F91 == 1` (measured **`0x00`**) and config bit 30 (satisfied). So `0x40002F91` is
the single remaining input on the `T` path, and `S` must move 1 → 2 for the session latch
(`0x40003CB0` bit 6, measured `0`) to assert.

### 7.3 ⚠⚠ RETRACTED — MY OWN STALE READING, NOT A FIRMWARE BEHAVIOUR

> **This section previously claimed the key-outside bit is stripped from the RX image on
> this module, and that the `rke-lock` trigger "would never fire" here. That was WRONG and
> is fully retracted.** The addresses inherited from `rke-lock` are correct.

**What I actually did.** I read `0x40000918` while the fob was **inside** the car, the
operator then moved the fob **outside**, I read a *different* set of cells without
re-reading `0x40000918`, and then computed "key-outside = 0" from the stale earlier value
while comparing it against a wire capture taken *after* the fob moved. I compared two
different physical conditions and blamed the firmware for the difference.

Caught only because the operator stated the fob position for the `473` runs. The
measurement itself never supported the claim.

**The truth, measured:**

| fob position | MS can1 `0x100` d1 | frames |
|---|---|---|
| outside | `0x97` (bit 7 = 1) | 190/190 |
| inside | `0x17` (bit 7 = 0) | 373/373 and 375/375 |

RAM `0x40000919` read `0x17` with the fob inside — **agreeing with the wire exactly**.
Nothing is stripped, and bit 7 is the key-outside bit precisely as `rke-lock` documented.

This is the project's own recurring failure mode (§15.8 "baseline first", §14.4 "a stale
decoded cell") committed again: **a reading is only evidence about the condition that held
when it was taken.** Any cell must be re-read after the stimulus changes, and every
RAM-vs-wire comparison must be same-instant.

### 7.4 ★ PRESS DIFF — RX MAPPING CONFIRMED, AND THE `rke-lock` PREMISE MEASURED (a)

`473_press_diff.py`, two runs, fob **inside** in both, null-control window stable at rest
in both.

RAM changes across a live LOCK press, against the wire in the same capture:

| RAM | byte | RAM change | wire change | |
|---|---|---|---|---|
| `0x40000918` | d0 | `0x02 → 0x0A` | `0x02 → 0x0A` | match |
| `0x4000091B` | d3 | `0x00 → 0x01` | `0x00 → 0x01` | match |
| `0x4000091E` | d6 | `0x00 → 0x3F` | rolling counter | match |
| `0x4000091F` | **d7** | **`0x00 → 0x11`** | **`0x00 → 0x11`** | **match** |

⇒ image base `0x40000918`, verbatim d0..d7 copy, **confirmed on the car's module**.
`d7 & 0xF = 1 = LOCK` with bit 4 set — the `rke_0x100_lock.md` decode reproduced exactly.

**The decisive comparison:**

| byte | ignition OFF | engine RUNNING |
|---|---|---|
| `0x4000091F` | `0x00 → 0x11` | `0x00 → 0x11` — **identical** |
| `0x4000091E` | `0x00 → 0x3F` | `0x00 → 0x3B` — counter only |
| `0x40000949` | `0x02 → 0x12` | `0x07 → 0x12` — same destination |

With ignition off the doors physically lock; with the engine running the stock BCM
refuses. **Yet the command reaches BCM RAM identically in both cases.**

⇒ **The `rke-lock` premise is now confirmed on this module by direct measurement**: the RX
decode is *not* ignition-gated, and the suppression happens downstream of `0x4000091F`.
The run-lock trigger source (§4.1) is sound and needs no re-derivation.

### 7.5 ★ RAM PROOF ON THE CAR — `PwPck` IS LOAD-BEARING BUT NOT SUFFICIENT (a)

`474_ram_proof.py` plus two follow-ups, engine running, fob outside.
**Controls: `0x280` present (312 frames); poke-acceptance write confirmed in the same
session.** The car already serves `peek` + `LOADVAL` + `POKE8`, so this cost nothing and
risked nothing — no flash was required to test the hypothesis.

Forcing `0x40002F5A = 8` (held on 12 of 17 pokes):

| observable | baseline | during | verdict |
|---|---|---|---|
| `0x4000967C` | `0x86A5E508` | `0x86B5F508` | **bits 12 and 20 set, reversibly** |
| **AD888 state** `(>>0x14)&3` | **2** | **3** | **the run-timer machine ADVANCES** |
| session `S` `(>>18)&3` | 1 | 1 | no change |
| top `T` | 2 | 2 | no change |
| session latch `0x40003CB0` b6 | 0 | 0 | **never sets** |
| run timers `0x40009620/58` | 0 | 0 | **never start** |

Reproduced in a second run with fast sampling: AD888 states `[2, 3]` seen in both the
`PwPck=8` arm and the `PwPck=8 + 0x40002F91=1` arm. Adding the named `T: 2→1` input
changed nothing beyond what `PwPck` alone did.

**The run budget is already loaded at rest:** `r31[2]` = `0x000DBBA0` = 900000 ms =
**15 minutes**, matching AD888's `(cfg*5+5)*60000` with the config nibble = 2. The timer
is armed and waiting; it simply never starts counting.

⇒ **`PwPck == 8` is load-bearing — `FUN_000AD888` genuinely responds to it — but it is not
sufficient.** The session latch and the run timers stay dead. So the four-site compare edit
of §5.2.2 is **necessary but not sufficient on its own evidence**, and flashing it today
would flash a partial fix.

**Instrument notes, both mine:**
- `474`'s verdict logic compared only *derived* fields (S/I/T/bit23/latch) and printed
  "NO state movement" while the raw word had visibly changed. The excursion was found only
  by diffing the raw value afterwards. **A verdict must be computed over the same data the
  evidence lives in.**
- A 20 s hold run saw *nothing* because each poke was followed by eight sequential peeks
  (~0.5–1 s), by which time the PCM's `0x280` had overwritten the cell. The state-3
  excursion needs sampling within ~100 ms. That null was a sampling artifact, not a
  firmware fact — the same class as `bench_session_4.md` §4.4.

### 7.6 ★★ VEHICLE-OBSERVABLE REACTION TO THE POKE (operator, ground truth)

During the `PwPck = 8` pokes of §7.5 the operator reports, unprompted:

> *"during your tests dash briefly flashes some indications and show window
> 'buckle up' which usually shows right after starting engine"*

This is the single most important observation of the session, and it is **independent of
every instrument used above** — no peek, no candump, no script could have produced it.

**What it establishes:**

1. **The poke propagates out of the BCM and into the cluster.** The IPC is reacting to a
   vehicle-state change that the BCM broadcast because of a single forced RAM byte.
2. **The "buckle up" popup is the post-engine-start announcement.** The cluster believes a
   *fresh engine start* just occurred — exactly the behaviour expected when the BCM
   declares a remote-start/run transition while the engine is already running.
3. **`PwPck` is not merely an internal enum**: it drives outward-facing vehicle state, which
   raises the risk class of the §5.2.2 edit. Anything that forces this value will be visible
   to the driver and to other modules, not just to the RS machine.

**It also explains the §7.5 asymmetry.** The AD888 state machine advanced *and* the cluster
reacted, while the session latch stayed clear — so the value is genuinely consumed
downstream; only the latch's own condition is refusing. That is now the sole open question.

⚠ This is a *reaction*, not proof of a sustained session: the indications were **brief** and
the engine kept running normally on its own. Nothing here shows the BCM ever held ignition.

---

### 7.7 ★★★ THE SESSION-LATCH GUARD, READ DIRECTLY (a)

`475` (control PASS, 0 unswept) → `476` → `477`. The session latch has exactly **one**
setter and one clearer, and both are branch tails inside one large function:

```
0x0AEE2C  r30[0x90] S := 2          \  SESSION ENTRY -- S and the latch
0x0AEE32  APP_rs_session_latch |= 0x40   /  are set by the SAME code
0x0AEDA8  APP_rs_session_latch &= 0xBF     session exit
```

`r30[0x90]` is `0x4000967C` (`0x12` = 18 = the `S` shift), so **`r30 = 0x400095EC`** — the
same RS state block §7.5 sampled. Setting `S = 2` *is* setting the latch; they are one event.

**Correction to §2.3:** `0x40003E74 = 0xFF` is written by the entry *and* the exit path, so
it is **not** a session-active indicator. That earlier claim is withdrawn.

**The guard chain** (dispatch on `S` at `0x0AED00`, `S = (word >> 18) & 3`):

| addr | test | must be |
|---|---|---|
| `0x0AED08` | `S == 1` | current car state is **1** ✓ |
| `0x0AED16` | byte at flash `0x0081F3` `== 2` | **calibration gate** |
| `0x0AED24` | `r29[0x272]` bit | clear |
| `0x0AED2E` | `0x40001E7B` → subroutine `0x10CCCA` | |
| `0x0AED54` | `r29[0x25A] == 1` | or else `0x40003CE5` bit 5 |
| `0x0AED68` | `0x40003CB5` bit 3 | set |
| `0x0AED76` | `r29[0x120] == 3` | **≠ 3 ⇒ refuse** |
| `0x0AED7C` | `r29[0x11F] <= 1` | ⇒ **SET the latch** |

⇒ **The refusal is NOT about `PwPck`.** `PwPck` gates the AD888 run timer (§7.5) and the
outward vehicle state (§7.6), but the session latch is guarded by this separate chain —
principally a **calibration byte at `0x0081F3` that must equal 2** and the `r29[0x11C]`
block. This is why forcing `PwPck` moved the timer machine and the cluster but never the
session.

**Three ways into the session-entry block `0x0AEE2C`** (`477` tail, control PASS — 130 code
units decoded at SET, 45 at CLEAR):

```
0x0AED7E  se_ble cr0,0x0AEE2C     r29[0x11F] <= 1
0x0AED84  se_bne cr0,0x0AEE2C     r29[0x09] bit tested
0x0AED8C  se_b   0x0AEE2C         unconditional, after r29[0x00] bit test
0x0AEE1E  se_b   0x0AEE2C         from the r30[0x74] / r27 comparison path
```

Two instrument notes on `477` itself, both mine:

- It reported **"references TO 0x0AEE32: 0"**. That was a *query error*, not a blind spot:
  the branch target is `0x0AEE2C` (where `S := 2` begins), six bytes before the latch store
  I asked about. The four branches above are the real entries.
- **Bit-numbering conventions are mixed in one basic block.** `e_andi r7,r7,0xBF` clears
  LSB bit 6, while `se_bseti r7,0x19` uses MSB numbering (`31 - 25 = 6`) — the *same* bit.
  `475` printed them as "bit 6" and "bit 25" for that reason. Per AGENTS.md §8, read
  literal masks here and state the convention; the two latch bits are LSB **6** and **7**.

**Consequence for the build:** the §5.2.2 four-site edit set is *aimed at the wrong gate*
for run-lock. A cave built from it would reproduce exactly what the poke already
demonstrated — timer state movement and a cluster blink, with no session. **Not yet
buildable.** The next step is to read these guard cells on a **running** engine
(`ENOBUFS` with ignition off — the module sleeps) and find which one refuses.

---

### 7.8 ★★★ THE GUARD CELLS MEASURED LIVE, AND ONE BIT ATTRIBUTED TO THE HORN (a)

`478` on a running engine, fob outside. **Controls: `0x280` = 311 frames; poke-acceptance
YES.** Baseline of the §7.7 guard chain:

| cell | value | guard bit | verdict |
|---|---|---|---|
| `S` | 1 | `== 1` | PASS |
| `0x40003CB5` | `0x00` | bit 3 | **REFUSES** |
| `0x40003CE5` | `0x00` | bit 5 | **REFUSES** |
| `0x40003CC3` | `0x08` | bit 7 | **REFUSES** |
| `0x40003C42` | `0x20` | bit 5 | PASS |
| latch `0x40003CB0` | `0x00` | bit 6 | not set |

`478 --try-force` set all three refusing bits at once: **the latch never set**, but `S`
advanced 1 → 2. The operator then reported **the horn honking**. A three-bit stimulus
cannot attribute that, and the horn is a real vehicle output — so the combined arm was
**not repeated**.

**Attribution, one bit per arm** (`479`, null window before and after each arm, restore
verified between arms):

| arm | bit forced | `S` during | latch | **operator: horn** |
|---|---|---|---|---|
| 1 | `0x40003CB5` b3 | 1 | no | **no honk** |
| 2 | `0x40003CE5` b5 | **2** | no | **HONKED** |
| 3 | `0x40003CC3` b7 | *not run* | — | — |

Both null windows in each arm were stable (`S`/latch unchanged, no honk), so the honk is
**stimulus-locked to arm 2**.

⇒ **`0x40003CE5` bit 5 is not a passive gate — it drives the horn output.** Almost
certainly the RKE/remote-start *chirp* command. It must not be forced casually, and a cave
must never set it as a means of opening the session.

**Causal finding from the restore.** After arm 2, `0x40003CB5` read `0x08` — a value
*this run never wrote* — and `S` stayed at 2 through a 10 s no-write window. Writing
`0x40003CB5 = 0x00` dropped `S` back to 1 immediately.

⇒ **`0x40003CB5` bit 3 is what HOLDS `S = 2`**, and the firmware set it itself in response
to arm 2. `S = 2` is therefore a genuine state the firmware will enter and sustain — but
`S = 2` alone is *not* the session: the latch stayed `0x00` throughout.

**Final state: all cells restored to baseline** (`CB5 = 0x00`, `CE5 = 0x00`, `CC3 = 0x08`,
`C42 = 0x20`, latch `0x00`, `S = 1`), verified by re-read.

**Still not buildable.** Three of the guard chain's absolute bits are now understood, but
none of them opens the latch, and one of them honks the horn. The remaining unknowns are
the `r29[...]` cells (`r29[0x120] == 3`, `r29[0x11F] <= 1`), whose base is still unresolved.

### 7.9 ★★★ RE-RUNNING THE PROVEN RS SEQUENCE ON A RUNNING ENGINE (a)

Operator's proposal: the earlier work already achieved a **real firmware-injected start**
(`vehicle_session_1.md` §15.9 — operator-confirmed, dash showed "remote start", PATS passed,
PCM powered up and transmitted `0x280`). It only failed to *sustain*, because the engine
fired on residual rail pressure and starved in 1–2 s with no fuel prime. On an
already-running engine that failure mode does not exist. So: re-run the same injection.

**Safety, established before running:** the crank path requires `0x40002E3F < 6`; with the
engine running it measures **`0x07`**. The starter therefore cannot engage — the firmware's
own interlock, verified live rather than assumed.

**Run 1 — `405_hold_sequence.py --press 3 --gap 1 --presses 2 --settle 15`.**
Injection armed correctly (`armed=1 ticks=40`, twice) and the control peek passed. Result:
**nothing advanced.** `F91` stayed `0`, no crank, run timers dead.

The BEFORE block explains why, and it is *not* the same blocker as before:

```
top state 0x4A87E4E4 -> T = 2        <-- parked here
state1 timer 0x4E20 == limit 0x4E20  <-- already saturated
```

Per the machine documented in `405`'s header:

| T | behaviour |
|---|---|
| 1 | timer `0x40009654 += 10` toward limit, then → 3 + gate bit 20 |
| **2** | **needs `0x40002F91 == 1` AND config bit 30** ← we are here |
| 3 | needs `CB1` b7 / `C1E` b3 / `0x40002E3F > 5` |

⇒ **The old sequence worked from ignition-off, where the machine walks `T: 1 → 3` through
the timer. With the engine running the machine sits at `T = 2`, a different branch**, gated
on `0x40002F91 == 1` — exactly the input §7.2 named as "the single remaining one".

**Run 2 — injection held *and* `F91 = 1` supplied, 10 s.** Null window first (T stable at 2,
no latch). Result:

```
T:  2 -> 1     the top machine LEFT its parked state
inner word 0x86A5A508 -> 0x8AA5A508   (bits 26/27 move with T)
S = 1, latch 0x00, run timers 0, PwPck 5   unchanged
```

**`T: 2 → 1` is the first movement of the top machine achieved on a running engine.**

**But it does not stick.** After `F91` was restored to `0`, a 20 s pure-observation window
(no writes) shows **T back at 2**, timer still saturated at the limit, `S = 1`, latch `0x00`.

⇒ `T = 1` is held only while `F91 = 1` is actively supplied; the machine falls back as soon
as the stimulus stops. And with the state-1 timer already **saturated at its limit**, the
`T: 1 → 3` advance that the ignition-off path relies on does not occur — the timer would
have to be reset, or its increment is gated by something not yet identified.

**Status: the run-lock is closer but still not open.** Two independent levers now move real
state on a running engine — `PwPck = 8` (AD888 timer state, cluster reaction) and
`F91 = 1` (`T: 2 → 1`) — yet neither sets the session latch, and neither persists.

**All state restored:** `F91 = 0x00`, `T = 2`, `S = 1`, latch `0x00`, `ign = 0x07`.

### 7.10 ★★★ THE REAL MACHINE A, AND WHY THE RUNNING-ENGINE PATH CLOSES (a)

`481` decompiled `FUN_000AE8DC` in full. The state machine is **not** what `405`'s header
comment said, and the difference matters:

```c
T == 1: if (PwPck == 8 && gate bit23)      -> LAB_000AEA44   (T := 2)
        else if (timer < limit) timer += 10
        else { T := 3 ; gate |= 0x100000 }
T == 2: if (F91 == 1 && cfg bit30) { T := 1 ; timer := 0 }
T == 3: if ((CB1 >= 0 && relayB b3 == 0) || ign > 5) -> LAB_000AEA44 (T := 2)
```

**Correction to §7.9:** I presented `T: 2 → 1` as progress. The code shows that branch also
**zeroes the timer itself** — so my separate "timer reset" poke was redundant, and my
reading of what that transition meant was wrong.

**Correction to my own method — my stimulus was blocking the result.** Holding `F91 = 1` at
10 Hz meant *every tick* re-entered the `T:2→1` branch and re-zeroed the timer. The 28 s
hold showed the timer wrap at `0x4E20` back to `0x32` with `T` stuck at 1 for exactly that
reason. The instrument was defeating the experiment.

**Correct procedure — one pulse, then hands off.** `F91 = 1` pulsed once, then no writes
for 26 s:

```
 t= 0.1  T=1  tmr=0x0000E6
 t=18.6  T=1  tmr=0x004920     monotonic, no resets
 t=20.2  T=2  tmr=0x004E20     limit reached, machine leaves T=1
```

The timer path completes cleanly in **20 s** (matching the `0x4E20` = 20000 ms calibration)
— and the machine lands on **`T = 2`, never `T = 3`**. The session latch stayed `0x00` for
the entire run and the run timers never started.

⚠ **Honest limit of this measurement:** both `LAB_000AEA44` (`T := 2`) and the `T == 3` exit
write the same encoded value, so from outside I cannot fully distinguish "timer expiry set
T=3, which instantly bounced back" from "the `PwPck == 8` branch fired". Either way the
observable outcome is identical and settled.

**Why the running-engine path structurally closes:** `T = 3` is the crank state, and its
guard exits whenever `ign > 5`. With the engine running `0x40002E3F = 0x07`, so **the
machine cannot rest in `T = 3`** — it bounces straight back to `T = 2` by design.

⇒ **Replaying the proven ignition-off RS sequence cannot open a session on a running
engine.** The old sequence's route (`T: 1 → 3` → crank) depends on `ign < 6`, which is
false whenever the engine is running. This is a *structural* negative, not a tuning
failure — and it is the cleanest result of the session, obtained with the machine's own
code as the reference.

**State restored and verified:** `T = 2`, timer saturated at limit, latch `0x00`,
`F91 = 0x00`, `ign = 0x07` — the module returned to baseline on its own.

### 7.11 ★★★ `r29` RESOLVED — AND THE SESSION GUARD IS THE SAME IGNITION CELL (a)

`482`, control PASS. The two remaining guard cells are no longer unknown.

The tracker resolves both block bases from the enclosing routine (Ghidra splits this region
into 42-byte branch-tail "functions", so fragment boundaries had to be ignored):

```
0x0AE8E2  e_lis r30,0x4001 ; e_add16i r30,r30,-0x6a14  -> r30 = 0x400095EC
0x0AE998  e_lis r29,0x4000 ; e_add16i r29,r29,0x2d20   -> r29 = 0x40002D20
```

**Control:** `r30` must equal `0x400095EC`, known independently from §7.7 (`r30[0x90]` is
`0x4000967C`, whose `S` field behaved exactly as the code predicts in live testing). It
does. ⇒ the `r29` result is trustworthy.

⚠ **Instrument bug found and fixed by that control.** The first run reported
`r30 = 0x3FFF95EC` — off by exactly `0x10000` — because the tracker sign-extended an operand
that Ghidra had *already* printed as negative (`-0x6a14`), subtracting `0x10000` twice. The
control caught it immediately; without it, `r29` would have been wrong by the same amount
and every derived address would have been garbage. Fixed in `482` with a comment recording
the trap.

**The resolved guard cells:**

| expression | address | guard | measured (engine running) |
|---|---|---|---|
| `r29[0x11F]` | **`0x40002E3F`** | **`<= 1` ⇒ SET THE LATCH** | **`0x07`** |
| `r29[0x120]` | `0x40002E40` | `== 3` else refuse | — |
| `r29[0x25A]` | `0x40002F7A` | `== 1` branch | `0x00` |
| `r29[0x272]` | `0x40002F92` | bit test | — |

★ **`0x40002E3F` is the "ign code" cell already measured at `0x07`** in §7.9/§7.10 — and the
session guard requires **`<= 1`**.

⇒ **The session latch is gated on the same ignition-state cell that closes machine A.** This
is an independent corroboration of §7.10 arrived at from a completely different direction:
the latch path and the crank path both refuse for the *same underlying reason* — the engine
is running, so `0x40002E3F = 7` rather than a low "remote-start-eligible" value.

**This is the coherent answer to the whole investigation.** The BCM does not have a
"declare a remote-start session" state that is reachable while the engine runs under the
key; `0x40002E3F` encodes the ignition/run source, and every RS entry path tests it.
Forcing `PwPck` moved a timer and the cluster; forcing `F91` moved machine A; neither could
open the session because neither addresses this cell.

### 7.12 ★★★ THE ATTEMPT LOCKOUT, AND TWO RETRACTIONS OF MY OWN CLAIMS (a)

**Operator ground truth, unprompted:** *"Previously I've noticed that BCM allows certain
amount of remote-start tries, and then cancels next with similar honk. Until I run engine
from standard interior button."*

`481` confirms the mechanism exactly:

```c
if (cfg bit25 && (PwPck - 5) > 2) {            // PwPck NOT in 5..7
    if (lockout_timer <= limit) {
        if (attempt_count != 0) lockout_timer += 10;
        goto LAB_000AED00;                      // -> the session-latch guard chain
    }
}
attempt_count = 0;  lockout_timer = 0;          // reset
```

Measured on the car: **cfg bit 25 = 1** (lockout enabled), limit `0x36EE80` = 3,600,000 ms
= **60 minutes**, `APP_rs_attempt_count` = `0x4000966C`, lockout timer = `0x40009630`.

★ This also resolves a §7.7 unknown: `r29[0x272]` = **`0x40002F92`**, which reads `0x49`
(bit 1 clear) — so that particular guard *passes*. And `LAB_000AED00` **is** the
session-latch guard chain, meaning the lockout path is a doorway into it.

#### Controlled A/B from a clean baseline (`485`, two runs)

Both runs: peek control PASS, `attempt_count = 0` and `lockout_timer = 0` verified before
starting, null window flat, single `F91` pulse, then hands off. One variable changed.

| observable | run 1 (no assist) | run 2 (`--assist`) |
|---|---|---|
| `0x280` (PCM) | **0 frames** | **574 frames — POWERED** |
| `attempt_count` | `0x00` throughout | `0x00` throughout |
| `lockout_timer` | `0` throughout | `0` throughout |
| gate bit 20 | never set | never set |
| `F91` | never `2` | never `2` |
| session latch | `0x00` | `0x00` |

#### ⚠ RETRACTION 1 — the PCM power-up and horn chirp were MINE, not the firmware's

In §7.9-era testing I reported that the PCM powering up was *"the real remote-start action,
the same one §15.9 recorded during the confirmed start."* **That is withdrawn.** The A/B
above isolates it: the PCM powers up **only** when `--assist` forces `C1E` bit 3 and `CB1`
bit 7. `C1E` is `APP_rs_relay_pair_B` — poking it drives the PCM power relay directly,
bypassing the state machine. With identical clean baselines and one variable changed, the
attribution is unambiguous.

This also explains the horn: the PCM is being powered by a forced relay bit while the BCM's
own machine says no remote start is running — the operator's described **refusal chirp** is
exactly the expected response.

#### ⚠ RETRACTION 2 — the lockout was not what blocked us

On learning of the lockout I suggested our earlier failures may have been measured in a
locked-out state. **The clean runs refute that**: `attempt_count` never left `0x00` in
either run. The BCM **never counted these as remote-start attempts at all**, so the lockout
path was never entered and cannot be the blocker.

Note the logic: with `PwPck = 0x01`, `(1 - 5)` unsigned wraps large so `> 2` is *true* — the
branch should have been taken had execution reached it. It did not. **The refusal is
upstream of the lockout.**

#### What is now established

Across both runs machine A still walked `T: 1 → 2` over 20 s, so the machine itself runs
normally — the injected sequence is simply **not recognised as a remote-start request**.

⇒ Individual RS *outputs* are drivable by forcing cells (PCM relay, horn, AD888 timer,
cluster). **Session entry at `0x0AEE2C` has never been reached once**, from ignition-off,
ignition-on or engine-running. No combination of RAM pokes gets there.

⇒ **Run-lock requires a firmware edit that branches into the session-entry block.** That
conclusion is now supported by controlled experiment rather than inference.

**All state restored and verified:** `F91 = 0x00`, `CB1 = 0x00`, `C1E = 0x00`, latch `0x00`,
`attempt_count = 0x00`, `lockout_timer = 0`, `T = 2`.

---

---

### 7.13 ★★★ WHAT THE LATCH ACTUALLY DRIVES — BIT 6 REPORTS, BIT 7 HOLDS (a)

This closes the open risk recorded in the TL;DR: *"setting the session latch is not proven
to hold ignition."* It does not. **We were aiming at the wrong bit.**

`487` scanned every reader of `0x40003CB0` across the application block.
**Control 1 PASS** — recovered both known writers from `475` (`0x0AEDB6`, `0x0AEE46`).
**Control 2 PASS** — the reader set differs from an unrelated cell's (17 vs 16 functions,
overlap only `UNSWEPT`), so the scan is cell-specific. 4 unswept neighbourhoods reported.

**The readers split cleanly by bit — and `0x40003CB0` is a byte of independent flags**, the
same structure as `0x40001D82` in §466. Conflating the bits would repeat that error.

| bit | readers | role |
|---|---|---|
| **6** | `FUN_0009D96A`, `FUN_0009DBA0` (only two) | **status reporting** |
| **7** | `APP_rs_machineA` ×2, `FUN_000AD26C`, 4 unswept in `0x0DAxxx` | **run-hold** |

#### Bit 6 is a reporting flag — decompiled, both consumers identical

```c
if (session_latch & 0x40)
    r31[0x38] = (r31[0x38] & 0xF007FFFF) | 0x800000;
```

That is the *entire* body of both consumers. No pad write, no relay, no ignition cell — it
inserts a constant into a bitfield (bits 23..27), i.e. a status/CAN signal value meaning
"remote start active". Both live in `0x09Dxxx`, a region the discrimination control showed
is distinct from the pad-driver set.

⇒ **Setting bit 6 would have made the BCM *announce* a remote start without holding
anything.** Had we built the §4 cave as designed, it would have produced a dash indication
and no run-lock — the exact failure the TL;DR warned about, now confirmed rather than feared.

#### Bit 7 is the run-hold flag — and the teardown is explicit

From `FUN_000AD26C` (`488`):

```c
cVar7 = APP_rs_session_latch;
if (-1 < cVar7) {              // signed char >= 0  ==  BIT 7 CLEAR
    DAT_40002F91 = 0;          // CRANK OUTPUT CLEARED
    param_3[0x103] = 0xFF;
    param_4[0x90] = (param_4[0x90] & ~0x30000) | 0x10000;
}
```

While bit 7 is **clear**, the firmware *actively tears down* the crank output every tick.
**Bit 7 set is what suppresses the teardown** — it is the "a remote start is genuinely
running, do not dismantle it" flag. Consistent with `487`: `APP_rs_machineA` reads bit 7 and
that same function touches `relay_pair_B`, and the eight `andi 0x7F` sites are the teardown
writers.

★ **Bit 7 has exactly ONE setter image-wide**: `0x0A9490` in `FUN_000A947A`
(`475`, independent scan) — `APP_rs_session_latch |= 0x80`.

#### Consequence for the design

The §4 cave targets `0x0AEE2C` (bit 6). **That target is wrong for run-lock.** The correct
target is whatever gates `FUN_000A947A`'s bit-7 set — that is the flag which keeps the
engine running rather than merely declaring that it is.

This also re-frames every negative in §7.5–§7.12: they were attempts to reach a *reporting*
flag. The run-hold flag was never the thing being probed.

**Next:** derive the guard on `0x0A9490` (the single bit-7 setter) the same way §7.7 derived
the bit-6 chain. Static work; no vehicle needed.

---

### 7.14 ★★★ THE BIT-7 GUARD — IT IS THE IMMOBILISER, NOT A RUN-HOLD SWITCH (a)

§7.13 named `0x0A9490` (the sole bit-7 setter) as the corrected cave target. `489`–`491`
resolve what gates it, and the answer changes the design again.

**`489`** — decode control PASS (282 code units). Key structural finding:
**no branch targets `0x0A9490`; the block is reached by fallthrough only**, so the guard is
the chain above it. (The range-sweep was used deliberately: §7.7's single-address query
returned a false "0 references".)

**Most of this region is UNSWEPT** — `0x0A9262`, `0x0A9334`, `0x0A93E4`, `0x0A94AA` all lie
outside any Ghidra function, so `gw_dec_owner.py 0xA9262` fails with *"no function … unswept
block?"*. The enclosing routine was found instead through the reference manager:
**`FUN_000A90CE` / `FUN_000A90E0`**, both branching to `0x0A9262`.

#### ⚠ RETRACTION — my fallthrough reading was wrong

From raw disassembly I concluded a *"learn/commit pattern: compare 5 bytes, and if they do
NOT match, store the new value and set bit 7."* The decompile of `FUN_000A90CE` refutes it:

```c
if (DAT_400019E5 == 1) {                   // VERIFY arm
    if (0x40002E16..1A == 0x40003BF2..F6) goto exit;
    DAT_40003BF8 = 0; DAT_40003D7E = 0xFF; DAT_40003BF7 = 0;
    FUN_000A8A02();                        // ... and NO bit-7 set
}
else if (DAT_400019E5 == 2 && Ram40001D88 bit24) {   // COMMIT arm
    DAT_40003BF2..F6 = 0x40002E16..1A;     // copy, no comparison
    APP_rs_session_latch |= 0x80;          // <<< BIT 7 SET HERE
}
```

Bit 7 is set on the **commit** arm, not the mismatch arm. My error came from tracing
fallthrough *across unswept code* — precisely the blind spot AGENTS.md §8 names. Raw
disassembly across an unswept boundary is not a substitute for a decompile.

#### What bit 7 actually means

`RXsig_ImmoTarget1Cmd` appears throughout the enclosing function, and the five bytes
`0x40002E16..0x40002E1A` are copied into a shadow at `0x40003BF2..0x40003BF6`.
**This is the immobiliser / PATS key-target path, not the remote-start machine.**
`DAT_400019E5` is its mode selector — `1` = verify, `2` = program/commit.

⇒ **Bit 7 is an "immobiliser has authorised this key" flag.** That fits `FUN_000AD26C`
exactly: while bit 7 is clear it clears the crank output every tick, i.e. *the BCM refuses
to sustain a crank unless the immobiliser has authorised the key*.

#### ⚠ PRECISION CHECK against our own measurements

**Every** live reading of `0x40003CB0` this session — engine running (§7.2, §7.8), ignition
on, ignition off (§7.12) — was `0x00`. So **bit 7 is clear while the engine runs normally
under the key**, and the engine plainly runs fine that way.

Therefore bit 7 is **not** a general "engine authorised to run" permission, and
`FUN_000AD26C`'s teardown is specific to the **remote-start crank path** — it does not gate
ordinary key-start running. `FUN_000A9416` (`491`) is a second entry to the same commit
routine and behaves identically (copies `param_4[2..6]` → `0x40003BF2..F6`, then `|= 0x80`),
so the sole-setter finding holds.

This refines the claim without changing the conclusion: the three-layer refusal stands, and
bit 7 remains reachable only from the immobiliser commit path.

#### Consequence — this is a security boundary, not a feature gate

Bit 6 only reports; bit 7 is owned by the immobiliser. So run-lock **cannot** be obtained by
setting either bit:

- forcing **bit 6** announces a session that holds nothing (§7.13);
- forcing **bit 7** from a cave would be asserting *"PATS has authorised this key"* without
  the immobiliser agreeing — bypassing the engine-immobiliser interlock, which is a vehicle
  security function, not a convenience feature.

⇒ **Recommendation: do not pursue run-lock through the session-latch byte.** Both bits are
now understood, and neither is a legitimate run-hold switch. If run-lock is still wanted,
the remaining honest avenue is the *output* path — what physically holds the ignition relay
once a genuine RS session exists — and whether it can be driven while the engine already
runs under a key the immobiliser has already authorised. That is a different and much
narrower question than forging PATS state.

---

### 7.15 ★★★ THE OUTPUT PATH ALSO REFUSES — THREE INDEPENDENT LAYERS (a)

§7.14 closed the session-latch route and left one honest avenue: the *output* path — what
holds the ignition once a session exists — on the theory it might be drivable while the
engine already runs under a PATS-authorised key. `488`'s full decompile of `FUN_000AD26C`
answers it, and the answer is no.

`FUN_000AD26C` is the RS **output / teardown** machine. It runs two nested stage fields
(`param_4[0x8C] >> 0x1A & 7` and `>> 0x17 & 7`), drives `param_4[0x90]` bit 6 and
`param_4[0x94]` bits 18–19, and owns the crank-output teardown identified in §7.13.

★ **The same composite test appears in four separate places in this one function:**

```c
bVar1 = DAT_40002E3F;                       // ignition source
(bVar1 == 7 && RXsig_PwPck_D_Stat == 5)     // == ENGINE RUNNING UNDER THE KEY
```

| site | behaviour when true |
|---|---|
| `0x0AD4B4` region | `goto LAB_000AD4B4` — exit |
| outer stage 2 arm | stage := 4 (hand off to dwell) |
| outer stage 4 arm | inverted: `PwPck != 5 \|\| ign != 7` required to keep running the dwell timer |
| else-branch | `goto LAB_000AD4B4` — exit |

Both values were measured live in §7.2 with the engine running: `ign = 0x07`,
`PwPck = 0x05`. So this is not an incidental combination — it is the firmware's explicit
encoding of "the engine is running under the key", and the output machine **detects it and
takes the exit/teardown branch**.

#### The coherent conclusion

The "engine running under key" state is tested at **three independent layers**:

1. **Entry** — machine A: `T = 3` exits when `ign > 5` (§7.10)
2. **Authorisation** — session-latch guard: requires `ign <= 1` (§7.11); bit 7 is the
   immobiliser's (§7.14)
3. **Output** — `FUN_000AD26C`: four separate `ign == 7 && PwPck == 5` tests, all leading to
   exit or teardown (this section)

⇒ **Run-lock is not blocked by one missing bit that a cave could supply.** The BCM refuses
to hold a remote-start session on a key-started engine by consistent design, re-checked at
entry, authorisation and output. Any cave would have to defeat all three layers, one of
which is the immobiliser interlock.

**Recommendation: close the run-lock line of work.** The goal as originally specified —
*"the BCM keeps holding ignition itself, exactly as after a normal remote start"* — is not
reachable on this firmware without forging PATS authorisation, which is a vehicle security
boundary rather than a feature gate.

What *is* proven achievable, and is documented above, is the trigger half: LOCK + key-outside
detection is exact on this module (§7.4), and individual RS outputs (PCM power relay, horn,
cluster indications, run timers) are drivable. If a narrower feature is wanted — for example
holding the PCM powered, or a dash indication, on a LOCK press — that is buildable with the
proven `rke-lock` technique and does not touch the immobiliser. It would not, however, keep
the engine running after the key leaves.

---

### 7.16 ⚠ CONFLICT: §7.14's "immobiliser" framing is in doubt (a)

The operator asked whether the LOCK + RS×2 sequence acceptor had been found. It had — see
below — and checking the prior record surfaced a **direct conflict with §7.14** that must be
recorded rather than quietly resolved.

**The sequence acceptor (previously established, not new):**

| element | location | source |
|---|---|---|
| sequence acceptor | **`FUN_000ADE12`** — state-8 arm needs enum 8 **plus a fob-identity match** against an ID stored by the **enum-1 (LOCK)** arm | `remote_start.md` §7.1, `vehicle_session_1.md` §12 |
| machine A | `FUN_000ACCD4`, entered by fallthrough from `0x0ACCC8`, **zero references** | §15.1 |
| command code | `APP_rke_command_code` `0x40002DA2` ← MS `0x100` d6:d7 (`0x1811` LOCK, `0x1818` RS) | §14 |
| press counter | `0x4000966C`, incremented at `0x0AD852` — the two-press requirement | §15.3 |

That identity term is *why* the human sequence is LOCK-then-RS×2: LOCK registers the fob, and
the RS arm checks it.

**The conflict.** `vehicle_session_1.md` §15.3 lists **stage 0** of the *genuine* remote-start
sequence as:

> *"RS session latch `0x40003CB0 |= 0x80` — only set site image-wide is `0x0A9490`"*

§7.14 examined that same site, found `RXsig_ImmoTarget1Cmd` in its enclosing function, and
concluded it belongs to "the immobiliser, not the remote-start machine" — which is what the
recommendation to close the work rests on. **Both cannot be right in the way they are
written.**

Circumstantial support for the §15.3 reading: the setter copies **five** bytes
`0x40002E16..1A` → `0x40003BF2..F6`, and the PATS challenge is HS `0x150` **d3..d7 — also
five bytes** — and this BCM *is* the PATS master, so composing a challenge is its own job.
On that reading, bit 7 is the BCM's own RS **PATS-challenge step**, performed on every
genuine remote start, not a foreign subsystem.

**What was tested (`492`, `493`, both controls PASS):**
- the five bytes have 3 readers each in strict parallel — a real 5-byte structure
- a **second** 5-byte mirror exists at `0x400094AE..B2`, written by 22 sites, **read by none**
  in scannable code — characteristic of a TX signal buffer
- `0x150` d3..d7 is the frame image `0x40000790..94` (`tx_frame_map.json`), and `0x40000790`
  carries exactly one **DATA** reference, from a descriptor at `0x14124C`

**Status: UNPROVEN, not disproven.** The mirror → `0x150` link could not be established:
- displacement scanning missed the mirror entirely — it is accessed as `se_stb rX,0x0(r27)`,
  i.e. **through a pointer**, which is invisible to that idiom (found only via the reference
  manager)
- a literal-pointer search for the mirror returns 0 hits, **but the control cell
  `0x40003BF2` also returns 0** despite 12 known references — the instrument is blind here,
  exactly as AGENTS.md §8 warns about `e_lis`+`e_add16i` address construction

⇒ Two instrument bugs of mine were found and fixed en route (Python `or`/`and` precedence;
negative-displacement rendering for cells whose low half ≥ `0x8000`). Neither changes a
recorded result, but the *third* blindness — pointer-based access — is why the question
remains open.

**Consequence:** §7.14's recommendation to close the work is **suspended pending this
question**. If `0x0A9490` is the RS PATS-challenge step rather than a foreign immobiliser
gate, the security framing was wrong and the design question reopens. Resolving it needs the
consumer of `0x400094AE..B2` identified through its pointer, not by displacement or literal
scan.

---

### 7.17 THE POINTER TRACE — four instruments, still UNRESOLVED (a)

Attempt to settle §7.16 by identifying the consumer of the challenge mirror
`0x400094AE..B2`. **The question remains open.** Recording what each instrument could and
could not do, because the failures are the useful part.

**1. Displacement scan** — blind. The mirror is written as `se_stb rX,0x0(r27)`, through a
pointer, so there is no displacement to match. Found only via the reference manager
(22 writes, **0 reads** in scannable code — the signature of a TX buffer).

**2. Literal-pointer scan** — instrument validated, subject negative. Control: the `0x150`
image addresses `0x40000790` / `0x4000078D` *do* appear as literals (1 and 8 hits, in
descriptor tables at `0x14124C`, `0x140FE0`, …), so the method works for descriptors.
Sweeping the whole block `0x40009400..0x400095FF` found only **two** referenced addresses,
neither ours. ⇒ the mirror is **not** bound to a frame by a descriptor-table literal.

**3. Register tracker** — control PASS (`r5 → 0x400092F0` at `0x0A8A0C`), but `r27`/`r6`/`r7`
at every mirror write and at `APP_rs_machineA`'s `0x0ACE44` resolve to **UNRESOLVED**: the
base is set outside the scanned window or arrives as a parameter.

**4. Struct-field scan** — not cell-specific, so no conclusion. `0x400093A0 + 0x10E =
0x400094AE`, i.e. the mirror is a **field in a structure**, not a standalone global. But
displacement `0x10E..0x112` appears image-wide with many different base registers
(`r3`, `r4`, `r5`, `r23`, `r28`, `r29`, `r30`, `r31`…), i.e. the same field offset in many
unrelated structures. Exactly the trap AGENTS.md §8 names — *"if every access is `disp(rX)`,
test whether the apparent global is a field in a common structure"*. Without base-register
resolution these rows are not evidence.

**One lead worth keeping:** `APP_rs_machineA` reads displacement `0x10E` at `0x0ACE44`. If
its `r7` is `0x400093A0`, machine A reads the challenge mirror and §15.3's reading is
correct. `r7` could not be resolved, so this is a **lead, not a finding**.

**Instrument bugs found and fixed during this work** (none changes a recorded result):
- Python precedence: `if m in LOADS or m in STORES and "(" in t` — grouped wrongly.
- Negative displacement rendering: cells whose low half ≥ `0x8000` print as e.g. `-0x6b52`,
  so an unsigned-only lookup silently misses them.
- `e_or2i`/`e_or2is` take **two** operands; requiring three made the tracker skip every
  low-half load built that way.

**Status of the §7.14 vs §15.3 conflict: UNRESOLVED.** The honest position is that
`0x0A9490` is reached from code containing `RXsig_ImmoTarget1Cmd` (§7.14, decompiled and
solid) *and* is named as RS stage 0 by §15.3 (also evidence-based). Both observations stand;
the interpretation does not. The run-lock conclusion stays **suspended**.

**What would settle it**, in decreasing order of cost-effectiveness:
1. Resolve `r7` at `0x0ACE44` by decompiling `APP_rs_machineA`'s caller chain — if machine A
   reads the mirror, §15.3 wins.
2. Vehicle test: capture HS `0x150` d3..d7 during a **real fob remote start** while peeking
   `0x400094AE..B2`. If the bytes match the wire, the mirror *is* the PATS challenge source
   and §7.14's framing is wrong. This is decisive and needs no reverse engineering at all.

---

### 7.18 ★★★ THE ACCEPTANCE CHAIN, AND A CORRECTION TO §7.11 (a)

Operator's question: *"So `FUN_000ADE12` matches the key and after the second RS press, what
does it do next? Call another function?"* — answered by decompiling it (`494`) and its
consumer (`495`).

**It calls nothing.** `FUN_000ADE12` contains **zero** function calls in 147 lines. It is a
pure state machine; the state lives in `param_3[0x88]` bits 12–15 and every arm writes
`(word & 0xFFFF0FFF) | (state << 12)` and returns.

With `param_5 = 0x40002D20` (the RKE struct — same base as `r29`, §7.11 control PASS):

```
state 7 : valid && !bit4 && fobid match              -> STATE := 8
state 8 : cmd==8 && valid1 && FOBID MATCH && valid2  -> STATE := 2
state 2 : valid && !bit4 && fobid match              -> STATE := 3, timer := 0
state 3 : cmd==8 && valid1 && bit4 && FOBID && valid2 ->
              STATE := 4
              0x40002F7A = 1     <- the acceptance verdict
              0x40003FFB = 0xFF  <- dirty flag
              0x40003FFC = 0xFF  <- dirty flag
```

Two RS presses traverse **two distinct states** (8→2, then 2→3), with the fob-ID compared
(`p5[0x84] == p3[0x7F]`) at *every* step against the ID the **LOCK** arm stored into `+0x7F`.

**The handoff is by dirty flag, not by call.** Control PASS — the known announce flag
`0x40003F53` shows the same WRITE + PARAM shape:

| flag | refs | consumer |
|---|---|---|
| `0x40003FFB` | 6 (5 writes) | **`FUN_00080E10`** at `0x080E14` — `VOL_test_and_clear_dirty` idiom |
| `0x40003FFC` | 5 | all writes, no consumer found — companion flag |

`FUN_00080E10` also **reads the verdict** `0x40002F7A` at `0x080E22`, so it clears the flag
and reads the result in one place. **That is the next stage.**

**Why our injections always failed, mechanically:** `0x40002F7A` is read by
`APP_rs_machineA` at `0x0ACD3A`, and `vehicle_session_1.md` §14.3 lists it among the cells
that stayed unmoved through every injection. `FUN_000ADE12` never reached state 3 because
the **fob-ID match never held for a synthesised press** — so the verdict stayed `0` and
machine A read `0`.

#### ⚠ CORRECTION TO §7.11 — my "single ignition cell" claim was too strong

`FUN_00080E10`'s entry guard is:

```c
(dirty(0x40003FFB) && r31[0x25A] == 1) || (dirty(0x40003E91) && CE5 b5)
  && r31[0x120] == 3
  && (r31[0x11F] < 2 || r31[9] bit1 || r31[0] bit6)
```

with `r31 = 0x40002D20` — the same struct. Re-reading the §7.7 disassembly confirms the
**session-latch chain has the identical three-way OR**:

```
0x0AED7C  se_cmpli r0,0x1   ; r29[0x11F]
0x0AED7E  se_ble   -> 0x0AEE2C      <=1        => SET LATCH
0x0AED82  se_btsti r0,0x1e  ; r29[9]  LSB bit1
0x0AED84  se_bne   -> 0x0AEE2C      OR bit1    => SET LATCH
0x0AED88  se_btsti r0,0x19  ; r29[0]  LSB bit6
0x0AED8C  se_b     -> 0x0AEE2C      OR bit6    => SET LATCH
```

§7.11 stated *"the session latch is gated on the same ignition cell `0x40002E3F` … every RS
entry path tests it"*. **That overstates it.** `0x40002E3F <= 1` is only the **first of
three alternatives**; either `0x40002D29` bit 1 **or** `0x40002D20` bit 6 also opens the
latch **with no constraint on the ignition cell at all**.

⇒ The §7.15 "three layers all keyed to `0x40002E3F`" conclusion is weakened for the
*authorisation* layer. The entry layer (machine A, §7.10) and the output layer (§7.15) tests
were read directly and stand; the authorisation layer has an **unexplored OR** with two
alternative openings that were never measured on the vehicle.

**Consequence:** the suspended conclusion stays suspended, and now for a second reason. The
next question is what `0x40002D29` bit 1 and `0x40002D20` bit 6 are — both are fields of the
**RKE struct**, i.e. plausibly fob/command state rather than ignition state. If either is
reachable on a running engine, the authorisation layer is not the barrier §7.11 claimed.

---

### 7.19 THE TWO ALTERNATIVE OPENINGS — one is a decoded INPUT SIGNAL (a)

Following §7.18's correction: the session latch opens on
`r29[0x120] == 3 AND ( r29[0x11F] <= 1 OR r29[0x009] bit1 OR r29[0x000] bit6 )`.
`496` (**control PASS** — recovered both known latch-chain reads `0x0AED80`/`0x0AED86`)
and `497` identify the writers.

**Attribution discipline:** ARM 1 used the reference manager (idiom-independent, bound to
the exact cell by Ghidra). ARM 2's pointer-form scan returned **20989 sites** for
displacement `0x0` alone and is reported as *unattributed* — displacement `0x0`/`0x9` off an
unknown base proves nothing (AGENTS.md §8; the §7.17 failure). Only ARM 1 results are used
below.

| cell | refs | sole writer |
|---|---|---|
| `0x40002D20` (alt B, bit 6) | 158 (mostly `PARAM` = struct base, not byte 0) | `FUN_00048C9E` |
| `0x40002D29` (alt A, bit 1) | 30 | `FUN_00048C9E` |

**`FUN_00048C9E` is a bulk signal unpacker** — 1869 lines writing dozens of
`0x40002Dxx`/`0x40002Exx` cells, every one in the same
`(x & 1) << n | old & ~mask` idiom. That is a **CAN/LIN signal decode layer**, not
remote-start logic.

**Bit-level check of what it actually writes:**

| cell | bits written by `FUN_00048C9E` | our target |
|---|---|---|
| `0x40002D29` | 2, 3, 6, 7 | **bit 1 — NEVER written here** |
| `0x40002D20` | 0, 1, 3, 5, **6** | **bit 6 — MATCH** (`(bVar4 & 1) << 6`) |

⇒ **Alt B (`0x40002D20` bit 6) is a decoded input signal**, produced by the signal layer from
received traffic. It is not an internal RS state bit at all.

⇒ **Alt A (`0x40002D29` bit 1) has no writer in that function** — written elsewhere, or
reserved. Not yet resolved; do not assume it is dead.

#### Why this matters for run-lock

If alt B is set by ordinary vehicle traffic, then the session-latch guard can be satisfied
**with no constraint on the ignition cell** — which is precisely the possibility §7.11
excluded and §7.15 built on. The authorisation layer would then not be a barrier at all.

**This is cheaply testable and needs no reverse engineering:** peek `0x40002D20` and
`0x40002D29` on the car, engine running, and read bits 6 and 1. Both cells are already
peek-readable with the flashed build.

| observation | consequence |
|---|---|
| bit 6 set while engine runs | authorisation layer is **open**; §7.11/§7.15 wrong; run-lock reopens |
| both clear while engine runs | the OR adds nothing in practice; §7.15's conclusion survives |

Until that measurement exists, the run-lock conclusion remains **suspended** (§7.16) and now
has a second, independent reason to doubt it.

---

### 7.20 ★★★ THE WHOLE GUARD CHAIN MEASURED — THE REAL GATE IS THE FOB VERDICT (a)

`498` on the car (peek control PASS, read-only). Engine off, `0x280` absent — correctly
flagged by the script, so powertrain cells are not treated as engine state. Every guard in
the §7.7 chain read in one pass:

| # | guard | measured | verdict |
|---|---|---|---|
| 1 | dispatch `S == 1` | `S = 1` | OK |
| 2 | flash `0x0081F3 == 2` | `0x02` (static) | OK |
| 3 | `0x40002F92` bit 1 clear | `0x49`, bit1 = 0 | OK |
| 4 | **`0x40002F7A == 1` OR `0x40003CE5` bit 5** | **`0x00`** / **bit5 = 0** | **REFUSE** |
| 5 | **`0x40003CB5` bit 3** | **`0x00`** | **REFUSE** |
| 6 | `0x40002E40 == 3` | `0x03` | OK |
| 7 | OR-group (§7.19) | alt-IGN `0x00` ✓, **alt-B bit6 = 1** ✓ | OK |

**Two findings that change the picture:**

**(a) The §7.19 OR-group is already satisfied — via *two* independent alternatives.**
`0x40002D20 = 0x60`, so **alt-B bit 6 is SET**, and it is set *by the signal unpacker*, not
by RS logic. The ignition alternative is also satisfied. So the OR-group is **not** a
barrier, confirming §7.18's correction and further weakening §7.11/§7.15's
"everything is keyed to `0x40002E3F`" framing.

**(b) The guard that actually refuses is the FOB-IDENTITY VERDICT.**
`0x40002F7A = 0x00` with its OR-alternative `0x40003CE5` bit 5 also clear. That cell is the
output of `FUN_000ADE12` state 3 (§7.18) — set **only** when the LOCK + RS×2 sequence
completes with a genuine fob-ID match.

This is consistent with **every** failure recorded this session, and with
`vehicle_session_1.md` §14.3's measurement that `0x40002F7A` stayed unmoved through all
injection attempts. It is the honest answer to *"why does nothing we inject open the
session"*: the BCM is waiting for a real fob to be authenticated, not for an ignition state.

⚠ Note `0x40003CB5` bit 3 also reads 0 — but §7.8 showed the firmware sets that bit **itself**
in response to RS activity (it self-set after arm 2 and held `S = 2`), so it is plausibly
downstream of the verdict rather than an independent barrier. Not proven; stated as the
weaker claim.

#### Where this leaves the conclusion

The §7.15 conclusion ("three layers, all keyed to the ignition cell") is now **substantially
wrong at the authorisation layer**: that layer is gated by fob authentication, and its
ignition test is one of three alternatives, two of which are already open.

What has *not* changed: no injection ever produced a genuine fob-ID match, so the session
never opened. The barrier is real — it is simply **authentication**, not ignition state.

**Still to measure:** the same pass with the engine actually running (`0x280` present), to
confirm alt-B bit 6 stays set. `498` is written and validated for exactly that; it refuses to
claim engine-state results without `0x280`.

---

### 7.21 ★★★ THE SEQUENCE MACHINE READ LIVE — AND THE COMPLETE EXPLANATION (a)

`FUN_000ADE12`'s parameters resolved from the entry region (tracker control: `r5` resolves
to `0x400095EC`, the RS block already known from §7.7/§7.11; `r7 → 0x40002D20` reproduces
the documented `param_5` binding):

| param | value |
|---|---|
| `param_3` | **`0x400095EC`** |
| `param_5` | `0x40002D20` (RKE struct) |

So the sequence machine's own cells are peek-readable:

| field | address | meaning |
|---|---|---|
| `p3[0x88]` | **`0x40009674`** | sequence state, `(>>12) & 0xF` |
| `p3[0x7F]` | **`0x4000966B`** | **stored fob ID** |
| `p3[0x3C]` | `0x40009628` | press-window timer |
| `p5[0x84]` | `0x40002DA4` | incoming fob ID |

The two "valid" terms also resolve: `(&UNK_ffff95e1)[param_4]` with `param_4 = 0x40000000`
gives `0x400095E1` and `0x400095E2` — the **RKE-code-valid dirty flags** written by
`APP_rs_announce_consumer` (`450.out`). They are *not* the identity; the identity is the
separate byte compare `p5[0x84] == p3[0x7F]`.

**Live reading on the car (peek control PASS, read-only):**

```
0x40009674 = 0x00006688   ->  STATE = 6
0x4000966B = 0x00             stored fob ID -- NONE
0x40002DA4 = 0x02             incoming fob ID from a past real press
0x40002DA2 = 0x1818           residual RemoteStart code (our injections)
0x400095E1 = 0x00  0x400095E2 = 0x00   valid flags cleared
0x40002F7A = 0x00             fob verdict -- the guard that refuses (§7.20)
```

**State 6 is the LOCK-registration arm** (`494`):

```c
case 6: if (DAT_00008116 != 1 && (cmd & 0xF) == 1 && valid1 == 1
            && p5[0x84] != 0 && valid2 == 1) {
            p3[0x7F] = p5[0x84];      // STORE THE FOB ID
            STATE := 7;
        }
```

★ **The machine is parked in state 6, waiting for a LOCK press** (`cmd & 0xF == 1`).
Every injection this session wrote `0x1818` — **enum 8**, which state 6 does not accept.
The machine never advanced, and `stored fob ID = 0x00` proves no LOCK ever registered a fob.

#### The complete, coherent explanation

```
run-lock needs   0x40002F7A == 1          (§7.20, the refusing guard)
that needs       FUN_000ADE12 state 3     (§7.18)
state 3 needs    6 -> 7 -> 8 -> 2 -> 3
                 = one real LOCK press (stores the fob ID)
                   then TWO real RS presses, each re-matching that ID
```

⇒ **Nothing about ignition state, PATS or the immobiliser was ever the obstacle for this
path.** The obstacle is that the sequence machine requires a *real fob* to walk it from
state 6, and our injected enum-8 codes were ignored by the state it was actually sitting in.

This supersedes the framing of §7.11, §7.14 and §7.15 for the *authorisation* question:
those sections correctly read individual guards but attributed the refusal to the wrong
cause. The entry-layer (§7.10) and output-layer (§7.15) ignition tests were read directly
and still stand on their own terms.

#### What this means for run-lock — a genuinely better prospect

The run-lock trigger **is a real LOCK press from a real fob** (§7.4, proven exact on this
module). That press is exactly what state 6 wants. So the sequence could be walked
*legitimately*, with no forged identity:

1. real LOCK press → state 6 → 7, fob ID stored
2. the cave then needs states 7 → 8 → 2 → 3 to see enum 8 **with the same fob ID**

Step 2 is the open question: `p5[0x84]` is set by the RKE decode from the fob's own message,
so a cave would have to either replay the stored ID into it or drive the state word directly.
**Neither is yet designed, and neither requires touching PATS.**

**Cheapest next measurement:** press LOCK on the fob and watch `0x40009674` and `0x4000966B`.
If the state advances 6 → 7 and a fob ID appears, the whole chain is confirmed live and the
design question becomes concrete.

---

### 7.22 ★★★ CONFIRMED ON THE VEHICLE — THE SEQUENCE MACHINE WALKS ON A REAL LOCK PRESS (a)

Live test, peek control PASS, **read-only** (no pokes). Null window first: state stable at 6,
fob ID `0x00`. Then a real LOCK press on the operator's fob:

```
t= 0.1   state=6  fobID=0x00                 parked, waiting for LOCK
t=11.6   state=7  fobID=0x02  cmd=0x1F81     <<< LOCK PRESS -- FOB ID STORED
t=11.8   state=7  fobID=0x02  cmd=0x1F91
t=12.0   state=8  fobID=0x02                 <<< advanced to the RS-accept state
t=15.0   state=6  fobID=0x02                 <<< window expired; ID RETAINED
```

**Every prediction in §7.21 held:**

| prediction | result |
|---|---|
| state 6 is the LOCK-registration arm | **CONFIRMED** |
| a real LOCK press stores the fob ID at `0x4000966B` | **CONFIRMED** (`0x00 → 0x02`) |
| stored ID equals incoming `0x40002DA4` | **CONFIRMED** (both `0x02`) |
| the machine then advances toward RS-accept | **CONFIRMED** (7 → 8) |

**And it explains the whole session's failures in one line.** The live command codes during
the press are `0x1F81` / `0x1F91` — **low nibble 1 = LOCK**, exactly what case 6 tests. Every
injection used `0x1818`, low nibble **8**, which state 6 ignores. The machine was never
refusing on ignition, PATS or the immobiliser; it was sitting in a state that does not accept
enum 8.

**The press window is ~3 s.** State 8 at `t=12.0` fell back to state 6 at `t=15.0` — the
`p3[0x3C]` timer (`0x40009628`) expiring, i.e. the bounded window `LAB_000AE052` implements.
The second RS press must arrive inside it. Note the **fob ID is retained** across the
timeout, so the registration survives.

Wire corroboration (MS `can1` `0x100`): `d6:d7` = `1F 81` / `1F 91`, `d0` `0x02 → 0x0A` on the
press frames — the press demonstrably reached the bus.

⚠ **Instrument bug found and fixed.** The first attempt captured **35829 frames, all from
`can0`, zero from `can1`** — a single `candump can0 can1` subprocess silently dropped the
second interface, so the RKE frame was invisible and the run looked like "no press". Fixed by
running one `candump` per interface. The earlier null was an instrument artifact, not a
vehicle result.

#### What this changes for the design

The run-lock trigger is a **real LOCK press**, which is exactly what state 6 consumes — so
states 6 → 7 → 8 happen *for free, legitimately, every time the driver locks the car*. No
forged identity, no PATS involvement.

The remaining gap is narrow and now precisely stated:

```
have:   6 -> 7 -> 8   from the real LOCK press          (confirmed above)
need:   8 -> 2 -> 3   requires enum 8 with cmd fob ID == stored fob ID,
                      twice, inside the ~3 s window
```

A cave would have to present enum 8 **with `0x40002DA4` matching the stored `0x4000966B`**
during that window. Both cells are known and readable; the stored ID (`0x02`) is the
vehicle's own value, not a secret to be forged — the cave would be replaying the fob's *own*
identity byte immediately after the driver's genuine press.

**Next measurement:** press LOCK then RS twice on the fob, watching the same cells, to
observe states 8 → 2 → 3 and the verdict `0x40002F7A` going to 1. That confirms the full path
end-to-end before any cave is designed.

---

### 7.23 ★★★★ BREAKTHROUGH — FORCING THE VERDICT OPENS A REAL RS SESSION (a)

The operator asked for a VBF that edits `FUN_00080E10` to always accept the RS verdict.
**That edit was tested first with two pokes instead of a flash**, because "always accept" is
exactly "make the guard true", and every guard input is pokeable:

| guard term | measured | forced |
|---|---|---|
| `dirty(0x40003FFB)` | cleared | poke `0xFF` |
| `RKE[0x25A] == 1` | `0x00` | poke `0x01` |
| `RKE[0x120] == 3` | `0x03` | already true |
| OR-group | alt-B bit 6 set | already true |

**Result — the BCM entered a genuine remote-start session:**

| cell | before | during/after |
|---|---|---|
| **latch `0x40003CB0`** | `0x00` | **`0x80` — bit 7 SET** |
| **`PwPck` `0x40002F5A`** | `0x01` | **`0x08` = remote start running** |
| `0x40003BA8` | `0xFF` | `0xBE` — bit 2 driven |
| `0x40003BB8` | `0x00` | `0x03` published |
| state `0x40008B00` | `0x01016000` | `0x020A6000` |
| **PCM `0x280`** | **0 frames** | **747+ frames — POWERED** |
| CAN IDs | 34 | **67** |
| **run timers** | `0` | **counting — `0x0004AB00` of `0x000DBBA0` (15 min)** |

**Operator-observed:** turn signals double-flash (the RS acknowledgement), *"all other seems
to be working"*.

#### ⚠⚠ RETRACTION OF §7.14 — bit 7 is NOT the immobiliser's

§7.14 concluded that latch bit 7 belonged to the immobiliser and that setting it from a cave
would mean forging PATS authorisation; §7.15 built "close this work" on top of that.
**Both are wrong.** Bit 7 is set as a *consequence* of the RS verdict being accepted, through
`FUN_00080E10` — no immobiliser involvement, no PATS forgery. The `RXsig_ImmoTarget1Cmd`
code §7.14 found near `0x0A9490` is a *different* path to the same byte, not the only one.

This also resolves the §7.16 conflict in favour of `vehicle_session_1.md` §15.3: that site is
part of the genuine RS sequence, as §15.3 always said.

#### ⚠ The flash count diagnoses my method

Operator: *"during this poke the turn signals flash about 3-5 double-flashes; on a regular RS
it makes one double-flash."*

The dirty flag was poked at **10 Hz for 10 s**, so the guard accepted **repeatedly** — each
accept re-armed and re-published, giving 3–5 acknowledgements. A real fob RS sets the flag
**once** → one accept → one flash.

⇒ **The cave must be ONE-SHOT: set the dirty flag on the press edge only, never per tick.**
This is the same self-defeat as `vehicle_session_1.md` §14.5, where a cave wrote
`0x40003FF1 = 0xFF` every tick and thereby reset the counter it was trying to advance.
Recording it as a design constraint before any cave is built.

#### Status

Latch bit 7 was cleared manually and the session **continued** — `PwPck` stayed `8`, PCM
stayed powered, run timer kept counting. So the latch is an *indicator/arming* bit, not the
thing that holds the session; the run timer owns the session's lifetime (15-minute budget,
matching `FUN_000AD888`'s `(cfg*5+5)*60000`).

**Run-lock now looks achievable**, and by a route that touches neither PATS nor the
immobiliser. The remaining design questions are narrow:
1. one-shot edge generation for the dirty flag;
2. whether the same acceptance works with the engine *already running* under the key
   (`ign = 7`, `PwPck = 5`) — untested; every measurement above was with ignition off.

---

### 7.24 ★★★ THE RUN-LOCK CASE TESTED DIRECTLY — ACCEPTED, BUT NO SESSION (a)

The decisive experiment: the §7.23 poke repeated with the **engine actually running under the
key**. This is the run-lock case itself.

**Preconditions verified before the stimulus** (peek control PASS, null window flat):

```
ign 0x40002E3F = 0x07     PwPck = 0x05     0x280 = 353 frames   (engine running)
AND-term 0x40002E40 = 0x03        satisfied
OR-group: altB 0x40002D20 = 0x60  bit6 SET -> satisfied WITHOUT the ignition term
latch = 0x00   verdict = 0x00   run timers = 0
```

**Stimulus: ONE-SHOT** this time (per §7.23's operator-diagnosed constraint) —
`verdict = 1`, then `dirty = 0xFF`, once, then hands off for 30 s.

**Operator-observed: a single double-flash** — confirming both that the command was accepted
*and* that the one-shot fix works exactly as predicted (3–5 flashes before, 1 now).

#### The acceptance provably ran

`0x40003FFB` was poked `0xFF` and read back **`0xFB`** — bit 2 cleared.
`FUN_00080E10` calls `VOL_test_and_clear_dirty(&DAT_40003FFB, 5)`, and by the known mask

---

---

### 7.25 ⚠⚠ CALLFN INCIDENT — I ALLOW-LISTED FOUR UNCALLABLE ADDRESSES (a)

The operator asked whether the verdict-consumers could be called one at a time to find which
actually opens the session. The flashed build had no way to invoke code (probed live: every
candidate DID → `NRC 0x31`), so a CALLFN service was built, verified (ALL CHECKS PASSED) and
flashed.

**The first live call ran off the end of the target and never returned.**

```
CALLFN 0x080E10   ->  reply: None
                      seqState   0x00006688 -> 0x140A6688
                      innerState 0x86A5E600 -> 0x86A5E508
                      topState   0x4A87E2E4 -> 0x4A87E4E4
                      gate       0x34007FFF -> 0x30807FFF
```

Operator: *"BCM tries to power on PCM, but turned off after a second."*

#### Root cause — four of five targets are not functions

Static check run **after** the incident (three seconds, no vehicle needed):

| target | insns | returns |
|---|---|---|
| `0x0ACCD4` `APP_rs_machineA` | 440 | **1 `se_blr`** — a real function |
| `0x080E10` | 9 | **0** — ends `se_beq` |
| `0x0AD924` | 27 | **0** — ends `se_beq` |
| `0x0AD888` | 53 | **0** — ends `se_bne` |
| `0x0AE8DC` | 22 | **0** — ends `se_b` |

They are **branch-tail fragments**. They do not end in a return; they fall through into
whatever follows. `se_bctrl` to one of them executes real RS code — including the PCM-power
path, which is exactly what the operator saw — and never comes back, so the cave could not
send its UDS reply.

#### My error, stated precisely

I identified the *register-inheritance* hazard (these fragments inherit `r29`/`r30`/`r31`)
and mitigated it with host-supplied bases. **I never asked the prior question: do these
addresses return at all?** Worse, I nominated `0x080E10` as the *safe control* — "should only
flash" — and it was one of the four broken ones.

This is the §7.17 lesson repeating in a more expensive form: the region is full of
branch-tail fragments, which I had already documented twice, and I still treated their entry
points as callable functions.

#### Fix — made unbuildable, and the gate was proven to discriminate

`301_build_cave.py` now refuses to build if any `CALL_ALLOW` entry lacks a return
instruction. Two details that matter:

- **It consults the ANALYSIS image.** The build project (`BCM_C1MCA`) has 2249 functions and
  neither candidate is swept there; the analysis project (`BCM_OwnerFlash`) has 13588 and
  knows both. The first version of the gate checked the build image and refused *everything*
  — a gate that cannot pass rather than one that discriminates. It also re-verifies the two
  images are byte-identical at each address, so the borrowed opinion applies.
- **Proven with a negative control**: `0x080E10` was temporarily re-added, and the gate
  passed `0x0ACCD4` (440/1) while refusing `0x080E10` (9/0) and aborting the build
  (`logs/513_gate_negctl2.out`).

New build: `sha256 8496b945298b90faa246c5200e0847110dec61897aae3b711d898d20bd7d2712`,
ALL CHECKS PASSED, `CALL_ALLOW` reduced to the single callable target.

The **currently flashed** cave still permits all five, so `508_callfn_host.py` refuses the
four host-side with an explanation — the only guard available without a reflash.

**Vehicle state after the incident:** self-recovered within ~1 s; verified stable across a
15 s read-only watch (single state, PCM off, 34 IDs), all RS cells at baseline. No damage.

---

### 7.26 ★★★ WHY "CALL THE CONSUMERS ONE BY ONE" CANNOT WORK HERE (a)

Following §7.25, the same return-check was applied to **every** verdict reader, not just the
five that had been allow-listed:

| entry | name | insns | returns | writes session state |
|---|---|---|---|---|
| **`0x0ACCD4`** | **`APP_rs_machineA`** | **440** | **1** | seqState, gate, crank, relayB, CB1 |
| `0x0AD924` | `FUN_000AD924` | 27 | **0** | runT1, runT2, innerState, gate |
| `0x04C0EA` | `FUN_0004C0EA` | 1193 | **0** | — |
| `0x0AD754` | `FUN_000AD754` | 39 | **0** | — |
| `0x0AECBC` | `FUN_000AECBC` | 51 | **0** | — |
| …10 more | | 6–21 | **0** | — |

**1 of 15 verdict readers is a callable routine.**

#### Control — is that normal for this image, or specific to the RS code?

| scope | functions | with a return |
|---|---|---|
| random sample, image-wide | 400 | **98 (24 %)** |
| RS region `0x0AC000..0x0AF000` | 128 | **4 (3 %)** |
| verdict readers | 15 | **1 (7 %)** |

⇒ A "Ghidra function" in this image usually is **not** a callable routine — and the RS region
is the extreme case at 3 %. The analysis has split large fallthrough routines into hundreds
of branch-tail fragments.

#### Consequence for the operator's question

*"Call the 21 consumers one by one to find which switches the BCM to RS mode"* **cannot be
done on this firmware** — not for want of a service (CALLFN now exists and works, §7.25) but
because **14 of the 15 readers are not callable code units**. Only `APP_rs_machineA` can be
invoked, and it is already known to write seqState/gate/crank/relayB/CB1.

#### It also explains two earlier dead ends

- §7.17 burned four instruments trying to trace pointers in this region and closed
  **UNRESOLVED**.
- §7.21 found machine A itself is *"entered by fallthrough, zero references"*.

Same root cause: this code is one large fallthrough chain, not a set of callable functions.
That is a property of the firmware's structure, and it bounds what any injection-style
approach can do here.

#### Honest limit of the measurement

"No return instruction" is measured against **Ghidra's** function boundaries. A fragment
whose real routine continues past the boundary *does* eventually return — just not inside the
span Ghidra assigned. That is exactly why `se_bctrl` to a fragment runs away: it executes
past the boundary into unrelated code. The metric is about **callability**, not about the
firmware being malformed.

---

### 7.27 ⚠⚠ v3 TESTED — THE RETURN-CHECK WAS NOT THE WHOLE CAUSE (a)

v3 flashed. **The build-time gate is confirmed present in the image**: every previously
allow-listed fragment is now refused *by the cave itself*, not merely host-side.

```
0x080E10 -> 62 DE BC    0x0AD924 -> 62 DE BC
0x0AD888 -> 62 DE BC    0x0AE8DC -> 62 DE BC    0x000000 -> 62 DE BC
```

Then the one remaining target was called — `APP_rs_machineA`, 440 instructions, a genuine
`se_blr` at `0x0AD1AC`:

```
CALLFN 0x0ACCD4  ->  reply: None            <-- SAME FAILURE
                     seqState   0x00006688 -> 0x14146688
                     innerState 0x86A5E600 -> 0x86A5E508
                     topState   0x4A87E2E4 -> 0x4A87E4E4
                     gate       0x30007FFF -> 0x30807FFF
```

Operator: *"BCM tries power PCM, but disable after half a second."*

#### The real cause — the function takes REGISTER PARAMETERS

```
0x0ACCD4  e_lis     r6,0x4000
0x0ACCD8  e_rlwinm  r0,r0,0x1e,0x1d,0x1f   <-- READS r0 BEFORE WRITING IT
0x0ACCE0  se_cmpli  r0,0x1
0x0ACCE2  e_blt / se_beq / e_beq ...        <-- 5-WAY DISPATCH on that value
...
0x0AD19A  e_lwz r7,0x88(r4)                 <-- tail READS through r4
0x0AD1A8  e_stw r7,0x88(r4)                 <-- and WRITES through r4
0x0AD1AC  se_blr
```

`e_rlwinm r0,r0,0x1E,0x1D,0x1F` = `(r0 >> 2) & 7`. **The function's first act is to dispatch
on a 3-bit state field passed in `r0`**, and its tail stores through `r4`. Neither is set by
the cave, which preloads only `r29`/`r30`/`r31`.

So it dispatched into an arbitrary one of five branches and stored `0x88(r4)` to an arbitrary
address. `se_bctrl` *does* set LR correctly, so the `se_blr` was never the problem — the
function simply never reached it.

#### ⚠ CORRECTION TO §7.25 / §7.26

I concluded the failure was *"targets that never return"*. That is **one** real problem —
the gate for it is correct and stays — but it was **not the whole cause**. Even the one
properly-returning function is not callable cold, because it takes register parameters I
never supplied. §7.26's structural finding (1 of 15 readers is callable) stands; the
inference that the callable one would therefore work does not.

#### Recommendation: stop calling, do not iterate

The next step would be to preload `r0` and `r4` as well — but:

- `r0`'s 3-bit field selects one of five machine-A states, and **which value is correct is
  unknown**; guessing runs a real state machine from an arbitrary state.
- `r4` is a struct pointer whose correct value is unresolved (§7.17 failed to trace pointers
  in this region with four instruments).
- Each attempt costs a live misbehaviour — twice now the BCM has attempted to power the PCM.

⇒ **CALLFN has answered its question in the negative.** The consumers cannot be invoked
in isolation on this firmware: 14 of 15 are not callable code units (§7.26), and the 15th
requires caller context that is not recoverable from static analysis. The service, the
allow-list and the build gate are all sound and worth keeping — the *approach* is what does
not work here.

**Vehicle state:** stable, `seq` back to `0x00006688`, single state across a 15 s read-only
watch, all RS cells at baseline. Recovered on its own both times.
