# RS_Force_Mode — a gated, sequenced running→RS state graft (design)

Status: DESIGN ONLY. No cave built. Read-only analysis so far. This supersedes
the "single arm bit" idea — the graft needs an ENUM sequencer, because a
make-before-break handoff cannot be expressed by one flag.

## Goal
From "engine running under the Start/Stop button" reach a held Remote-Start
session so the main ignition drops (dark cluster, silent audio, doors lockable),
WITHOUT the engine ever losing power, and return to normal when the key/fob is
confirmed in the cabin. Default OFF, gated, reversible.

## Why a single bit is wrong
The naive poke stalled the engine because "drop ignition" and "enter RS" ran with
no ordered handoff: the run-relay de-assert fired before anything adopted the
engine. A make-before-break sequence needs each hook to know WHICH PHASE we are
in and act accordingly. That is an enum, driven by one owner.

## RS_Force_Mode enum (scratch RAM, one byte; sole writer = the sequencer hook)
```
0 IDLE      every hook = pure OEM pass-through (default; safe)
1 ARM       armed; begin holding the run-relay latched
2 DROP_IGN  ign path advances running→off state, BUT relay-pin hook keeps
            0x40003CB1/0x40003C1E ASSERTED (PCM never loses power)
3 ENTER_RS  RS entry sequence injected; PwPck hook forces 5→8 so the crank
            machine ADOPTS the running engine (jumps to run phase, no starter);
            BCM→PCM crank request on HS-CAN shaped to "already running / no crank"
4 HOLD_RS   steady RS: PwPck pinned 8, relay held, teardown suppressed, cluster
            /audio/climate dark via power_mode path
5 EXIT      key-in-cabin confirmed → orderly return to normal run or off;
            every hook restored to pass-through
9 ABORT     panic → command-safe teardown to a known-good state
```
Only the sequencer (one periodic tick-hook) writes the enum. Every other hook
READS it. This is the discipline that avoids the multi-writer race that bit the
PwPck poke.

## Hook set (each reads RS_Force_Mode, shapes its site per phase)
| Hook | Site | Status | Behavior |
|---|---|---|---|
| PwPck remap | `0x49842` | BUILT ✔ (pwpck cave) | 5→8 in ENTER_RS/HOLD_RS; else pass |
| Relay-pin | writers of `0x40003CB1`,`0x40003C1E` (`APP_rs_machineA`, `FUN_000AD222`, `FUN_000AEAD2`, `FUN_000AD298`) | to build | in DROP_IGN/ENTER_RS/HOLD_RS block the de-assert → hold run-relay asserted |
| Ign transition | button-off power-mode path (`FUN_0008B71A`/`FUN_0008BCC0`) | to build | in DROP_IGN let state advance to off; the lethal relay drop is handled by relay-pin, not here |
| RS entry | `APP_rs_machineA` fallthrough entry `0x0ACCD4` | HARD | inject idle→RS as if fob began. ⚠ NOT callable cold (run_lock 7.25/7.27 — stalled PCM twice). Must be driven in-context, not called |
| BCM→PCM crank req | HS-CAN TX composing StrtrMtrCtl / RS crank request (via `APP_rs_crank_request` region `0xACE68`) | to trace | in ENTER_RS emit "running/adopt", never a fresh crank strobe |
| Teardown suppress | `FUN_000AD26C` (`ign==7 && PwPck==5` test) | to build | in HOLD_RS skip the abort that drops relays |
| Sequencer | one periodic tick | to build | sole enum writer; phase advance, timeouts, ABORT |

## SEAM QUESTION — ANSWERED (partial, favorable)
Q: in the button-off transition, is the run-relay de-assert separable from the
state advance?
Finding: **YES, they live in different functions.** The button power-mode
transition (`FUN_0008B71A`, `FUN_0008BCC0`) advances the power-mode ENUM (struct
field `r26[5]`: 1/2/4) and pokes bitfields in the power-context struct
(`r29+0x70`, `r29+0x8c`) — it does NOT itself clear the run-relay `0x40003CB1`.
The run-relay `0x40003CB1` bit7 is de-asserted by the RS/teardown machine
(`APP_rs_machineA` ×5, `FUN_000AD222` ×2, `FUN_000AEAD2`) — separate code.
→ Because state-advance and relay-drop are in different functions, a relay-pin
hook CAN hold the relay asserted across the gap: make-before-break is feasible
in principle. (Still to confirm: exact tick ordering between the power-mode
advance and the teardown relay-drop, so the pin is in place BEFORE the drop
would run.)

## Boundary of the BCM (important, from user + symbol scan)
- The BCM has NO fuel-pump / spark / crank logic (symbol scan: only
  `RXsig_FuelCutoffReq`, a received signal; no driver). The PCM owns
  fuel/spark/crank. So "PCM & fuel-pump don't disable themselves" = the BCM must
  KEEP THE RUN-RELAY ASSERTED (make-before-break); we prevent the power loss, we
  do not reach into the PCM.
- BCM→PCM crank/RS commands ARE sent over HS-CAN and are TX frames we can shape
  (like acc-fix/rke-lock at a mailbox). The PCM is separately modifiable, so a
  coordinated BCM+PCM change is on the table for the crank/adopt handshake.

## ★ CORRECTED POWER MODEL (from wiring diagram, user 2026-09-15)
The PCM is NOT directly powered by a BCM relay. The BCM has a **"PCM Wakeup"**
output to the PCM; the PCM then **latches its OWN power relay** and decides when
to power down. So there is no BCM relay whose de-assert kills the PCM — the
"hold PCM power" problem is really **"do not emit the BCM→PCM power-DOWN /
end-of-keep-alive request."** A CAN-signal / wakeup-line problem, NOT an internal
relay hack. Confirmed by decode: `0x40003CB1` (CB1) is the RS relay (guarded by
ign/RS context; 0x80 in RS / 0x00 in key-run) — NOT a run-power hold. There is
no run-power hold relay in the BCM to pin.

### BCM→PCM power/ignition signals (CAN-HS.dbc) — the real levers
- **`Ignition_Status`** in **BO_ 382 = BCM_h_FrP09** (CAN id 0x17E), TX by BCM.
  VAL 8=Start 4=Run 2=Accessory 1=Off 15=Invalid. Master ignition broadcast.
- `PtWakeupActv1/2/3_B_Rq` (BO_ 488, BCM): 1=Wake-up_Powertrain_via_HW, 0=Don't.
  The powertrain wakeup request mirrored on CAN — candidate keep-alive lever.
- `KeepNetInAfterRunECM` / `KeepNetworkPSCM`: these are RECEIVED by BCM
  (ECM/PSCM→BCM), NOT our TX lever. `EngIdlShutDown_D_Stat` (BO_728) also RX.

### The crux to resolve BEFORE any DROP_IGN build
During GENUINE fob-RS the cluster is dark (Ignition_Status=Off on the IPC side)
YET the PCM stays running. So Ignition_Status=Off ALONE does NOT command PCM
power-down — some other BCM broadcast (PtWakeup / keep-alive) holds the PCM up
during RS. Identify exactly WHICH BCM-transmitted signal transition is the "PCM
may power down now" request, so DROP_IGN suppresses only that while keeping the
PCM-alive signal asserted.
DECISIVE READ-ONLY TEST (no flash): candump BCM HS-CAN (0x17E + the BCM_h_FrPxx
set) during (a) normal key-run and (b) genuine fob-RS, and diff. The signal that
differs and correlates with the PCM staying alive = the keep-alive lever; the one
that goes Off/idle on a real shutdown = the power-down request. This answers the
user's own hypothesis ("find the power-off request emitted from BCM") with zero
risk and pins the exact TX signal DROP_IGN must shape.

### ★★ RESOLVED by two on-vehicle captures (2026-09-16) ★★
Files: candump-2026-09-16_152552.log (normal start/run/shutdown),
       candump-2026-09-16_153138.log (fob RS + shutdown).
Decoders: work/run_to_rs/40_/41_/42_*.py.

Normal key-run:  0x17E Ignition_Status = Run(4),  0x280 PwPck = Running(5).
Genuine fob-RS:  0x17E Ignition_Status = **Off(1)** for the WHOLE session,
                 0x280 PwPck = **RemoteStarted(8)**, engine RUNNING.

CONCLUSION: **Ignition_Status=Off does NOT command PCM power-down.** The PCM
stays alive during RS because the RS handshake / PwPck=8 says RemoteStarted, not
because ignition reads Run. This confirms the user's wiring-diagram model: the
power-down decision is a separate RS/keep-alive state, not the ignition
broadcast.

IMPLICATIONS for DROP_IGN (favorable):
1. We CAN broadcast Ignition_Status=Off (0x17E) on HS while the engine runs —
   genuine RS proves the PCM tolerates exactly that, no power-down.
2. The dark cluster comes FROM that same 0x17E=Off broadcast (the IPC reads
   0x17E) — so the ignition drop is HS-visible and gives the dark dash for free.
3. The PCM stays alive because of RS state (PwPck=8 — already built by the pwpck
   remap), NOT an ignition signal. Keep-alive = keep PwPck reading 8.
→ DROP_IGN reduces to: broadcast 0x17E Ignition_Status=Off AND hold PwPck=8. No
  relay pin, no separate keep-alive signal needed. Much simpler than the graft.

REMAINING CAVEAT (bench-test): in real RS the PCM entered RemoteStarted(8) via
its own crank. Our case flips 0x17E Run→Off while PCM is in Running(5). Must
confirm ORDERING: assert PwPck=8 remap BEFORE (or same tick as) the 0x17E=Off
broadcast, else the PCM may read Run→Off as a normal key-off and begin afterrun
before it re-reads PwPck=8. Test on bench: does PCM hold with (PwPck=8 then
0x17E=Off)? Also note 0x1E8/RStrtCPP (GWM 488) had ZERO frames in BOTH captures
— it is NOT on this HS bus (likely MS-CAN or gateway-internal); not our lever.

### ★★★ THE ENGINE-STOP COMMAND: PtLatchActv_B_RqBcm (0x360 bit1) ★★★
Corrections that led here (user, 2026-09-16):
 - We CANNOT hold PwPck=8: PwPck (0x280) is transmitted by the ECM/PCM, not the
   BCM. The pwpck remap only edits the BCM's internal RX copy (0x40002F5A); it
   does NOT change what the PCM broadcasts or believes. PCM owns its own mode.
 - IPC/interior (dark cluster, audio, climate) are on MS-CAN, not HS 0x17E.
So the real lever is: what BCM→PCM command tells the PCM to STOP. Found by
diffing BOTH shutdowns (work/run_to_rs/43_,44_*.py):

**`PtLatchActv_B_RqBcm`** = "Powertrain Latch Active Request from BCM",
frame **0x360 = BCM_h_FrP05, bit 1** (DBC start=1 len=1), received by ECM,TCM.
  • normal running: PtLatchActv = **1** ; at key-off drops to **0** → PCM
    releases its self-latch and powers down. THIS 1→0 IS THE POWER-OFF COMMAND.
  • RS session: PtLatchActv = **0** the whole time, engine still runs — RS holds
    the powertrain up via a DIFFERENT (RS-handshake) path, not this latch bit.

⇒ For "keep engine running with ignition dropped under the key", the lever is a
  single BCM TX bit: **hold PtLatchActv_B_RqBcm = 1 (block its 1→0)** on frame
  0x360 bit1. Pure acc-fix/rke-lock style mailbox edit. No relay, no PwPck (can't
  touch it), no RS handshake needed.
  Ignition on HS (0x17E) is an INDEPENDENT knob: set Run if the PCM needs it to
  keep fuelling, or Off for the dark-dash effect — decouple from the latch hold.

Secondary signals (confirm, not the lever):
  PwMdeExten_D_Actl 7→3 (normal only) = extended power-mode, a consequence of
  key-off; EngOff_T_Actl = engine-off TIMER (counts, not a command); CarMode,
  StrtInhbt_B_ReqElEMgt, FuelPumpStatus, StopStrtButtn all UNCHANGED.

### Next build (DROP_IGN v1, minimal, testable)
Hook the 0x360 TX packer (generic FlexCAN packer, same as acc-fix 0x030) to
force PtLatchActv_B_RqBcm bit HIGH when RS_Force_Mode armed. Bench test: engine
running under key, arm → the BCM stops being able to drop the latch → verify the
engine keeps running when ignition is turned off (key/button off). Locate 0x360
TX mailbox index + bit1 byte position in the BCM frame image first.

### ★ PtLatchActv DISPROVEN as the stop command (user spam test + timing)
User spammed 360#...02 (PtLatchActv=0) on a running engine — it did NOT stop.
Two independent reasons it is NOT the stop lever:
 1. RS COUNTEREXAMPLE: during genuine RS, PtLatchActv=0 the whole time and the
    engine runs → PtLatchActv=0 is not sufficient to stop.
 2. TIMING (work/run_to_rs/45_timing_order.py, normal shutdown):
      25.400 Ignition_Status→Off   (117 ms before PCM reacts) ← EARLIEST
      25.505 PtLatchActv→0         (12 ms before PCM reacts)  ← late, mid-seq
      25.517 PwPck→9 AfterRun      (PCM reacts)
    PtLatchActv drops 105 ms AFTER ignition and only 12 ms before the PCM
    reaction ⇒ mid-sequence step / consequence, not the initiator.
 (Caveat: a contended spam vs the real BCM's opposite value can false-negative,
  but combined with the RS counterexample the conclusion is solid.)
⚠ do NOT build the 0x360 PtLatchActv hook — disproven.

### REVISED lever hypothesis: Ignition_Status (0x17E) for a mode-5 engine
State table:
  RS running:    Ign=Off, PtLatch=0, PwPck=8(RemoteStarted) → engine RUNS
  normal run:    Ign=Run, PtLatch=1, PwPck=5(Running)       → engine RUNS
  normal keyoff: Ign→Off,             PwPck=5→9             → engine STOPS
Engine stops ONLY when PwPck=5(normal Running) AND Ignition_Status→Off. In RS the
PCM is in mode 8 and IGNORES Ign=Off. ⇒ for a mode-5 engine the stop trigger is
most likely **Ignition_Status→Off itself**, obeyed only because PCM is in mode 5.
Matches user framing ("send ignition Run if the PCM needs it"): hold 0x17E
Ignition_Status=Run and the mode-5 PCM never gets its stop trigger.
NEXT TEST (contended, but a POSITIVE is strong): during key-off, spam
17E#C010004000207C00 (Ign=Run). Engine keeps running/hesitates ⇒ ignition is the
lever → build the 0x17E hold hook. Stops cleanly ⇒ ignition alone isn't it
either (trigger may be a combination or MS-CAN); re-diff.

### ★★ OPTION B (firmware trace) RESULT — the "stop command" is internal ign_code ★★
User tested BOTH spam directions (Ign=Run injected while running-key-off attempt;
Ign=Off injected while running) — neither changed engine state. Both contended
vs the real BCM → inconclusive by CAN spam. So traced it in firmware instead.

TX-signal source map (work/owner/tx_signal_dict.json + can_id_map.json):
  0x17E Ignition_Status  source cell = **0x40002F07** (byte1 mask 0x3C), and
  0x40002F07 has ONE writer: FUN_0006B5F2 @0x6B632, which is a PURE DERIVATION:
    DAT_40002E40==3 ?  ign_code<4 →1(Off) ; 4,5→2(Acc) ; 6,7→4(Run) ; 9→8 ; else 0
                    :  0xF (Invalid)
  ⇒ Ignition_Status is DOWNSTREAM of ign_code_status (0x40002E3F). It is not an
    independent command; it just mirrors ign_code.

CONCLUSION: there is NO separate BCM→PCM "stop the engine" CAN command. Every
shutdown-correlated BCM signal (Ignition_Status, PtLatchActv, EngRun*, PwMde…)
is DERIVED from the internal ign_code_status (0x40002E3F) going 7(Run)→1/2(Off)
under the ign-supervisor. The PCM decides to stop because it sees Ignition_Status
leave Run — which happens because ign_code leaves 7. (In RS ign_code is driven to
1 while PwPck=8, so the PCM, in RemoteStarted mode, keeps running with Ign=Off.)

⇒ THE lever for "engine keeps running under the key with ignition dropped" is to
  control what the PCM's OWN mode does when Ignition_Status→Off. We can shape the
  BCM TX Ignition_Status independently (hook 0x17E TX packer OR the single writer
  FUN_0006B5F2 / cell 0x40002F07) — but whether the PCM keeps running depends on
  the PCM's mode (5 vs 8), which the BCM cannot set. The two failed spam tests
  are consistent with: a mode-5 PCM will stop on a CLEAN sustained Ign=Off and
  keep running on a CLEAN sustained Ign=Run — neither of which a contended spam
  produced.

### DECISIVE next step — clean sustained Ignition_Status via firmware (small VBF)
Build the minimal, safe test: hook the Ignition_Status writer so that when armed
(magic gate) the BCM emits a CHOSEN Ignition_Status regardless of ign_code —
either FORCE Run (test: does a normally-running engine keep running when the
button is pressed off?) or FORCE Off (test: does it stop while button still on?).
Two clean hook options, both single-site:
  (a) cell writer FUN_0006B5F2 @0x6B632 (`e_stb r7,0x1e7(r6)`) — overwrite the
      derived value under the gate; OR
  (b) the 0x17E TX packer site 0x4BED2 (src 0x40002F07 mask 0x3C) — shape only
      the outgoing frame, leaving internal ign_code intact (safer: does not
      perturb other ign_code consumers).
Recommend (b): it shapes ONLY the transmitted Ignition_Status, isolating the
"does the PCM obey a clean sustained Ign value" question with no internal
side-effects. Gated + reversible. This is the clean version of the spam test.

## Crank machine already supports "adopt if running" (from dec_crank_relay.txt)
The crank sub-state (`param_4+0x8c >>0x17 &7`, phases 0-6) is PwPck-feedback
driven: phase 1 → phase 6 (running) when `PwPck==8`. So with the PwPck remap
feeding 8, the machine jumps to the run phase instead of spinning the starter —
this is the mechanism that makes ENTER_RS non-cranking. Must still ensure the
BCM→PCM HS-CAN crank request matches (no starter strobe to the PCM).

## Open items before any build
0. POKE-TEST RESULT (on car, ign ON / engine off): poking phase_selector
   `0x40003BA9` to 0/2/3 had NO effect — read-back stayed `7E030101` (byte=0x03)
   every time. The supervisor (`FUN_000B165A`) re-derives it every tick and
   stomps the poke within microseconds. CONFIRMS: every transition lever
   (phase_selector, ign_code, power_mode, session latch, relays) is TICK-DRIVEN
   and CANNOT be poked — DROP_IGN and the whole graft REQUIRE firmware hooks at
   the stores, not pokes. Only latch-type cells (written once, then consumed —
   e.g. RS_verdict 0x40002F7A, or the abort-latched 0x40003A98) hold a poke.
   The poke bench is exhausted for transition levers.
   ⚠ tooling note: work/run_to_rs/37_cell_classify.py mislabeled phase_selector
   as latch-type; the vehicle is ground truth. Do not trust that heuristic.
1. Confirm tick ordering: relay-pin must be effective BEFORE the teardown/relay
   drop runs in the same tick (else a 1-tick power blip). Trace the periodic
   call order around `FUN_000AD26C` / power-mode handlers.
   ── TICK-ORDER TRACE RESULT (raw stream 0xAD160..0xAD28A) ──
   The run-relay `0x40003CB1` bit7 (mask 0x18? — bit index 0x18 via se_btsti,
   i.e. b3 of the byte; the "run" bit) is dropped in TWO places, each guarded:
   (a) machineA body 0xAD17A/0xAD1A0 — `se_bclri r5,0x18 ; se_stb r5,0(r6)` on
       the abort path (the same path that sets CB5|=8 chirp).
   (b) teardown fragment 0xAD264-0xAD268 — `se_lbz r7,(0x40003CB1); se_bclri
       r7,0x18; se_stb r7` — reached only when the dispatch selector
       `*(r6+0x90)>>0x10 & 3 == 2` (0xAD1D0/0xAD1DA) AND the ign-code
       `*(0x40002D20+0x11f)` (=ign) tests at 0xAD246 pass.
   CRUCIAL: the drop is NOT unconditional and NOT atomic with a state advance —
   it is a guarded read-modify-write gated on the dispatch selector and ign.
   → A relay-pin hook is FEASIBLE: hooking either the two machineA stores
     (0xAD17A/0xAD1A0) or the teardown store (0xAD268) to skip the bclri when
     RS_Force_Mode is in DROP_IGN/ENTER_RS/HOLD_RS holds the relay asserted.
     Because the drop sites are DISTINCT INSTRUCTIONS (not merged with the
     power-mode advance in 0x8Bxxx), there is a real seam — make-before-break
     is buildable by neutralizing exactly these bclri/stb sites under the gate.
   ⚠ There are THREE drop sites total (0xAD17A, 0xAD1A0, 0xAD268); a relay-pin
     must cover all reachable ones for the active phase, or the relay drops via
     an uncovered path. Enumerate which sites are reachable in the running→RS
     tick before building (machineA abort vs teardown selector==2).
   ── DROP-SITE ENUMERATION RESULT ──
   machineA dispatches on `uVar14 = (in_r0>>2)&7` (head 0xACCD4, r6 preloaded =
   0x40003CB1). Arms: 0→0xAD15E, 1→0xACCFA, 2→0xACD3A, 3→0xAD0EC, 4→0xAD114,
   >=5→0xAD15E(default).
   • Drops 0xAD17A and 0xAD1A0 are the CB1 bit7 clear (`se_bclri r5,0x18` =
     `&0x7F`, matches decompiler DAT_40003cb1&0x7f at lines 134/144). Both sit in
     the ABORT sub-paths of the uVar14==2 arm (crank/run-watch state) — the same
     blocks that set CB5|=8 (chirp). i.e. they fire when the run-watch arm
     decides to bail (entry-inhibit true, or timers exceeded).
   • Drop 0xAD268 is the TEARDOWN fragment, gated on dispatch selector
     `*(r6+0x90)>>0x10&3 == 2` AND ign test at 0xAD246 — a separate periodic
     path (FUN_000AD1B8 selector switch), not inside machineA.
   CONCLUSION for the running→RS tick: the session lives in the uVar14==2 arm,
   so the RELEVANT drops are 0xAD17A / 0xAD1A0 (machineA abort) — these are what
   killed the engine when we forced the verdict. The teardown 0xAD268 is a
   second, independent guard reached via the selector==2 path. A relay-pin hook
   MUST cover BOTH machineA drops (0xAD17A, 0xAD1A0) AND the teardown drop
   (0xAD268) = 3 store sites, since either machine can run in a given tick.
   All three are `se_lbz; se_bclri r,0x18; se_stb r,0(base=0x40003CB1)` — a
   uniform pattern, so one shared cave routine gated on RS_Force_Mode can
   neutralize all three (skip the store, or re-assert bit7 after). FEASIBLE.
2. Confirm tick ordering (superseded by item 1 trace above).
2. Trace the BCM→PCM HS-CAN crank/RS request frame + mailbox (shape it in
   ENTER_RS). Start at `APP_rs_crank_request` 0xACE68.
   ── CRANK-FRAME TRACE RESULT (CAN-HS.dbc + machineA) ──
   ★ KEY FINDING: the BCM DOES send the crank command over HS-CAN, and it is a
   BCM-transmitted signal we can shape:
     • `DriverCrankingReq` (1 bit, +UB) lives in **BO_ 336 = BCM_h_FrP02**,
       SENT BY BCM. (Earlier guess that ECM sends it was wrong — ECM only has a
       GenSigTimeout attribute for it; the transmitter of frame 336 is BCM.)
       0x336 = 822 dec = HS-CAN id 0x150. This is the actual "spin the starter"
       request to the PCM/ECM.
     • `RStrtCPP_D_Rq` (2 bit) in BO_ 488 (GWM_h_FrP00, BCM-sourced signal):
       VAL 0=Idle 1=RStart RequestOK 2=RStart Shut-Down 3=NotUsed — the
       initiate/cancel-RS control.
     • `StrtrMtrCtlMsgTxt_D_Rq` in BO_ 248 (ECM frame, BCM signal) — DISPLAY
       TEXT only ("press brake" etc.), NOT the crank command.
   IMPLICATION for ENTER_RS (adopt, don't crank):
     Because DriverCrankingReq is a BCM TX signal on frame 0x336, the ENTER_RS
     hook shapes it at the 0x336 TX packer (acc-fix/rke-lock style mailbox edit)
     to NEVER assert DriverCrankingReq when RS_Force_Mode is adopting a running
     engine. Combined with the PwPck=8 crank-machine adopt branch, the PCM is
     told "RS session, no crank" — no starter engagement on a spinning engine.
   TODO: locate the 0x336 TX mailbox index + the DriverCrankingReq bit position
   in the BCM frame image (start from acc-fix's 0x030 packer method; 0x336 uses
   the same generic FlexCAN TX packer). Bit 6 of byte per DBC (6|1@0+).
3. Pin the power-mode struct base (r26/r29) to absolute SRAM so DROP_IGN can be
   driven/observed by peek/poke.
4. RS-entry injection: since `APP_rs_machineA` is not callable cold, ENTER_RS
   must set the machine's INPUT context (its dispatch selector `r0>>2&7` and the
   power-context struct) so its normal periodic tick walks idle→RS — not a cold
   call. This is the single hardest and highest-risk hook.

## Safety rules carried forward
- Default OFF via 32-bit magic gate (as pwpck build).
- Every phase reversible; ABORT path to known-good; firmware cancel + disarm.
- Bench/in-car only in P + parking brake + open air.
- Never cold-call `APP_rs_machineA` (documented PCM-stall, run_lock 7.25/7.27).

## ★★★ PCM-WAKEUP EMITTER FOUND (candump pad_states + FUN_000B7C0A) ★★★
Live capture (52_pad_peek.py, tags sleep/opendoor/opendoor_off) — user heard the
PCM relay UNLATCH on opendoor_off:
  0x40003D14 bit7: 0 -> 1 -> 0   (sleep -> wake -> unlatch)  MATCHES relay
  0x40003D15 bit7: 0 -> 1 -> 0   (mirror)                    MATCHES relay
  (D11 bit4 -> pad 0x86/PI6 rose but STAYS set = "BCM awake", NOT pcm-wakeup)
NOTE: the GPDO peek (0xC3F906xx) read 0xEE junk — peek svc can't read SIUL periph
space; pad levels came from the RAM source flags instead (AGENTS §8).

EMITTER: FUN_000B7C0A (writes both D14 & D15 bit7). Top gate:
    if (ign_code_status < 6 && (*param_1 & 1)==0) {   // ign below Run
        *in_r0 &= 0x7f; *param_4 &= 0x7f;             // CLEAR wakeup -> unlatch
        state -> 3 (shutdown)
    } else {                                          // ign_code >= 6 (Run)
        *in_r0 |= 0x80;                               // HOLD wakeup asserted
        ... ~300-tick hold timer (299 < uVar2) before release
    }
=> The BCM's "power-off request" to the PCM is the DE-ASSERT of this wakeup flag,
   gated on ign_code_status < 6. PCM latches its own power relay and drops when
   wakeup goes low. This is the real stop trigger (NOT any CAN signal — all
   BCM->ECM signals were disproven).

HOOK PLAN (RS_Force_Mode): hook FUN_000B7C0A entry; when RS_Force_Mode active,
force the "hold" path (keep bit7 set) regardless of ign_code_status, so dropping
ignition does NOT clear PCM-wakeup -> PCM stays powered. Cave gated+reversible.
Physical pin driver is downstream of the flag; confirm the actual pad before
final build. Writers to also consider: FUN_000EEFE4 (UDS IOControl, sub 0/3,
returns NRC 0x31) may allow commanding wakeup directly; FUN_000F6C08 = sleep
clear-all.
