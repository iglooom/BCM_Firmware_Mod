# pwpck_true_takeover.md — BCM-internal patch to transition key-run → RS session

**Goal (operator):** engine running under the Start/Stop button → make the **BCM itself**
transition into a held Remote-Start session (main ignition drops, dark cluster, engine keeps
running), entirely by patching BCM internal logic. No fob, no external stimulus.

**Prereq / enabling change:** the PCM is genuinely switched to `PwPck_D_Stat = 8` by the
PCM patch (`PCM_Research/how-to-change-modes.md`) driven by the BCM `0x150` emitter
(`docs/pwpck_bcm_emit.md`). **This is the piece every earlier attempt lacked** and it is what
makes true takeover feasible rather than a self-stalling illusion — see §1.

Image: `JV6T-14C094-AD`. Analysis project `ghidra_proj_fullflash/BCM_OwnerFlash` (`cflash.bin`).
Levers below verified in Ghidra (`work/pwpck-bcm/10_takeover_recon.py`). **Design only — no cave
built. Requires the state simulator and a bench dry-run before any flash** (§6): forcing this
wrong stalled the engine twice in prior sessions.

---

## 1. Why genuine PwPck=8 changes the whole problem

Every prior run→RS attempt (`docs/run_to_rs/`) failed for the *same* reason: they faked
`PwPck=8` by remapping the BCM's **internal RX copy** (`0x40002F5A`) while the PCM kept
broadcasting `5`. So the PCM was really in `Running(5)`, and the moment ign-code dropped, the
mode-5 PCM saw `Ignition_Status→Off` and **shut the engine down** (`force_mode_design.md`
§"stall", `live_state_maps.md` §4). The BCM RS machines also gate on `PwPck==8`, so a fake copy
could satisfy *them* but not the PCM.

With the PCM patch + `0x150` emitter, `PwPck=8` is **real on `0x280`** and in the BCM RX copy.
Two consequences, both decisive:

1. **The teardown trap is disarmed for free.** `FUN_000AD26C` tears the session down on
   `ign==7 && PwPck==5` (4 sites). With `PwPck==8` genuine, that pair is *already false* — the
   teardown that killed the engine no longer fires. (`analysis.md` §1, `ign_supervisor.md`
   Option 2 note.)
2. **The PCM tolerates `Ignition_Status=Off` while running.** Proven by capture
   (`force_mode_design.md` ★★): genuine RS = `0x17E Ignition_Status=Off`, `0x280 PwPck=8`,
   engine running. A mode-8 PCM ignores ign=Off; a mode-5 PCM stops. So once the PCM is truly
   in 8, the BCM *may* drop ignition without stopping the engine.

**So true takeover reduces from the full "make-before-break relay graft" to: drive the BCM's
internal ign-code 7→1 while holding the PCM-wakeup asserted — on top of the genuine PwPck=8 the
PCM patch already provides.**

---

## 2. Target state (from on-vehicle capture, `live_state_maps.md`)

| cell | genuine RS | key run | who owns it |
|---|---|---|---|
| `PwPck` `0x40002F5A` | **8** | 5 | RX copy of PCM `0x280` — **now genuinely 8** |
| `ign_code` `0x40002E3F` | **1** | 7 | BCM ign supervisor (`FUN_0006A7AE` web, ~20 writers) |
| `Ignition_Status` src `0x40002F07` → `0x17E` | Off(1) | Run(4) | **derived** from ign_code by `FUN_0006B5F2` |
| PCM-wakeup `0x40003D14/D15` b7 | held 1 | 1 | `FUN_000B7C0A`, drops when ign_code<6 unless RS flag set |
| session latch `0x40003CB0` b7 | 1 | 0 | RS machineA |
| relays `0x40003CB1`=0x80 / `0x40003C1E`=0x08 | on | off | RS machineA / teardown |
| run timers `0x40009620/58` | counting | 0 | RS timer machine |

The **single real discriminator** the whole BCM keys on is `ign_code` (7=under-key,
1=RS-holds-ignition). `Ignition_Status` on `0x17E`, `PtLatchActv`, `PwMdeExten` are all *derived*
from `ign_code` — there is **no independent BCM→PCM "stop" command** (`force_mode_design.md`
★★ Option B: `FUN_0006B5F2` is a pure derivation of `ign_code`). So the lever is `ign_code`.

---

## 3. The internal levers (verified in Ghidra)

### 3a. `Ignition_Status` is a pure derivation of ign_code — `FUN_0006B5F2 @0x6B5F2`
```c
if (DAT_40002e40 == 3) {                    // power-context valid
    if      (ign_code < 4)      IgnStatus = 1;   // Off
    else if (ign_code-4 < 2)    IgnStatus = 2;   // Acc  (4,5)
    else if (ign_code-6 < 2)    IgnStatus = 4;   // Run  (6,7)
    else { IgnStatus = 0; if (ign_code==9) IgnStatus = 8; }  // Start
} else IgnStatus = 0xF;                     // Invalid
DAT_40002f07 = IgnStatus;                   // -> 0x17E TX  (writer @0x6B632)
```
⇒ drive `ign_code` to 1 and `Ignition_Status` becomes Off (dark dash + the "PCM may stop"
signal), *automatically*. No separate `0x17E` edit needed.

### 3b. PCM-wakeup emitter — `FUN_000B7C0A @0xB7C0A` (the real stop trigger)
```c
if (ign_code < 6 && (*param_1 & 1)==0) {    // ign below Run AND rs-active flag CLEAR
    *in_r0    &= 0x7f;                       // CLEAR PCM-wakeup 0x40003D14 b7  -> PCM powers down
    *param_4  &= 0x7f;                       //   mirror 0x40003D15 b7
    state = 3 (shutdown);
} else {                                     // ign>=Run  OR  rs-active flag SET
    *in_r0    |= 0x80;                        // HOLD PCM-wakeup asserted (~300-tick hold)
    ...
}
```
**This is the actual power-off request to the PCM** (`force_mode_design.md` ★★★ pad_states):
de-asserting `0x40003D14 b7` is what makes the PCM unlatch. Note the guard: wakeup is held even
with `ign_code<6` **when `(*param_1 & 1) != 0`** — that is the RS-active flag that keeps the PCM
alive during genuine RS. So there are two ways to keep the PCM up after dropping ign_code:
- **(i)** set that RS-active flag (`param_1` bit0), the way genuine RS does; or
- **(ii)** hook `FUN_000B7C0A` to force the HOLD path when armed.

### 3c. ign_code producers — no single bottleneck (`ign_supervisor.md`)
`ign_code 0x40002E3F` has **642 refs**, written by ~20 stores in a fallthrough web
(`0x6A69A..0x6B5xx`). The genuine-RS `ign=1` value is born triple-gated
(`uVar6==0 RS-idle && selector==0 && button∈{2,3}`) — **not reachable on a running engine**, so
we cannot just "let the supervisor emit 1." Two viable intercepts:
- **Consumer-side remap (preferred, mirrors the PwPck hook that worked):** leave the 20 producers
  alone; hook the **RS-relevant readers** of `ign_code` and feed them `1` when armed. The RS module
  readers live in `0x0AC..0x0AF` (`FUN_000AD26C` teardown, machineA, session clock). Small,
  contained, does not lie to the other ~150 consumers.
- **Producer-side value-remap at the commit epilogue:** hook where ign is stored and rewrite
  `7→1` under the gate. Rejected in the docs: no single post-tick store covers all paths.

### 3d. Session latch + relays — RS machineA (`FUN_000AE8DC` / `0xACCD4`)
Latch `0x40003CB0` b7 and relays `CB1`/`C1E` are set/cleared by machineA. The CB1 run-bit is
**dropped at 3 sites** (`0xAD17A`, `0xAD1A0` machineA-abort; `0xAD268` teardown), all the uniform
pattern `se_lbz; se_bclri r,0x18; se_stb r,(0x40003CB1)` — one shared gated cave can neutralise
all three (`force_mode_design.md` open-item 1 trace). **machineA is NOT cold-callable** (stalled
the PCM twice); it must be driven **in-context** by setting its inputs so its own periodic tick
walks idle→RS, never by a cold `se_bctrl`.

---

## 4. The minimal true-takeover hook set (given genuine PwPck=8)

Ordered by necessity. Each reads a shared `RS_Force_Mode` enum byte (sole writer = the sequencer),
default 0 = pure OEM pass-through, 32-bit magic-gated, reversible — the discipline from
`force_mode_design.md`.

| # | hook | site | phase behaviour | risk |
|---|---|---|---|---|
| 0 | **PwPck genuine 8** | PCM patch + `0x150` emitter (BUILT) | precondition — confirm on `0x280` before arming | — |
| 1 | **ign_code → 1** at RS-module readers | `0x0AC..0x0AF` reader set (enumerate) | ARM+: feed RS readers `1` instead of `7`; leave cluster/other consumers truthful | med |
| 2 | **PCM-wakeup hold** | `FUN_000B7C0A @0xB7C0A` entry | ARM+: force the `|= 0x80` hold path regardless of ign_code, so ign<6 does not unlatch the PCM | med |
| 3 | **CB1 relay pin** (optional) | `0xAD17A`, `0xAD1A0`, `0xAD268` | ARM+: skip the `se_bclri r,0x18` so the RS relay stays asserted | med |
| 4 | **Ignition_Status** | none needed | derived from ign_code by `FUN_0006B5F2` → Off automatically once #1 fires | — |
| S | **sequencer** | one periodic tick hook | sole `RS_Force_Mode` writer; ARM→HOLD→EXIT/ABORT; timeouts | — |

**Why this is far smaller than the old graft:** with the PCM genuinely in mode 8, we do **not**
need to fake the RS handshake, do **not** need to hold the (non-existent) run-power relay, and the
teardown trap is already disarmed. The remaining job is: convince the BCM's own RS-side logic that
`ign_code==1` (RS holds ignition) and keep the PCM-wakeup asserted through the ign drop. #4 comes
for free. #3 may be unnecessary if #1 makes the RS readers believe the session is legitimately held
— that is a simulator question.

### Sequence (make-before-break)
```
0 IDLE     all hooks pass-through (default; safe)
1 ARM      confirm PwPck==8 on 0x280 (genuine, from PCM). If not 8 -> ABORT.
2 HOLD_PCM force FUN_000B7C0A hold-path (wakeup stays asserted)   [hook #2 live]
3 DROP_IGN feed RS readers ign_code=1 [hook #1] -> IgnStatus=Off derives -> dark dash;
           PCM in mode 8 ignores Ign=Off -> engine runs; teardown pair (7&&5) never true
4 HOLD_RS  steady: PwPck 8 (PCM), ign-readers 1, wakeup held, relays pinned if needed
5 EXIT     key/fob confirmed in cabin -> restore all hooks to pass-through in order;
           PCM patch returns PwPck 5 via MOTIVE on 0x150; ign readers back to 7
9 ABORT    any precondition lost (PwPck!=8, timeout) -> immediate pass-through
```

---

## 5. Ordering rules (from the two stalls — non-negotiable)

1. **PwPck=8 must be genuine and confirmed on `0x280` BEFORE ign_code is dropped.** If ign drops
   while the PCM is still mode 5, the PCM stops (proven). ARM must read `0x280` and refuse if != 8.
2. **PCM-wakeup hold (#2) must be effective BEFORE the ign_code drop (#1)** in the same tick, or the
   `ign<6` path in `FUN_000B7C0A` clears wakeup for one tick and the PCM may unlatch. Sequencer
   enforces the phase order (HOLD_PCM before DROP_IGN).
3. **Never cold-call machineA.** If a session latch is wanted, set machineA's inputs and let its own
   tick walk in.
4. Everything default-OFF behind the 32-bit magic gate; disarm poke + the firmware `RSCANCEL` DID
   are the two independent stops; EXIT restores pass-through in reverse order.

---

## 6. What must happen before any cave (simulator + bench)

The prior work proved a wrong guess here stalls the engine. So, in order:

1. **Enumerate hook #1's exact reader set.** RS-module readers of `0x40002E3F` in `0x0AC..0x0AF`
   with their compare sites (reuse `10_takeover_recon.py` refs + `10_refs.py`). Confirm each is a
   genuine RS gate, not an unrelated consumer.
2. **Build a state simulator** over {PwPck, ign_code(as seen by RS readers), wakeup-flag,
   RS-active-flag} that predicts latch / teardown / wakeup for every combination — the same style as
   the `0x150` verifier's behaviour sim. Require: `PwPck=8 & ign_readers=1 & wakeup-held` →
   no teardown, PCM stays up, session holds; and the negative controls (`PwPck=5` → refuse).
3. **Read-only bench confirm** on the flashed poke build, engine running with the *real* PCM patch
   active: poke the genuine trigger so `0x280` reads 8, then peek `ign_code`, wakeup flag
   `0x40003D14 b7`, latch, relays — map what actually moves before hooking anything.
4. Only then build hook #2 (wakeup hold) — the safest single increment — and bench it alone (does
   the PCM stay up when ign is *manually* taken off with wakeup pinned and PwPck genuinely 8?).
5. Then hook #1 (ign-reader remap), then optionally #3, each behind the gate, each bench-validated.

---

## 7. Honest risk statement

- This changes what the BCM believes about vehicle power state and drops main ignition on a running
  engine. It is the highest-risk change in this project.
- It is only safe because (a) the PCM is genuinely mode-8 (not faked), (b) there is no hardware
  ignition interlock — Start/Stop only, firmware owns ign-code and the relays
  (`ign_supervisor.md` §"Vehicle fact"), and (c) every step is gated, reversible, simulated first.
- Even done right it may surface cross-module reactions (TCM/ABS on `0x280`, DTCs) not yet analysed.
  Bench in P + parking brake + open air, with the firmware `RSCANCEL` and disarm ready.

---

## 8. Recommended next step
Build **hook #2 (PCM-wakeup hold, `FUN_000B7C0A`) as the first increment**, behind the magic gate,
plus the reader enumeration for #1 and the simulator. #2 alone is testable and is the safety
foundation: prove the PCM stays powered when ignition is dropped *with genuine PwPck=8*, before any
ign-code remap touches the running engine.
