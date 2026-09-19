# ignforce VBF — clean sustained Ignition_Status test

Isolates ONE variable: the **transmitted** Ignition_Status on HS 0x17E, forced to
a chosen value with no on-bus contention (unlike the earlier candump-spam tests,
where the real BCM contended and made every result inconclusive).

## Artifact
- VBF: `work/run_to_rs/JV6T-14C094-AD_peekpoke-ignforce.VBF`
- sha256: `98ab715e8838851cbb7cf83448d8bd6524deb86e8bb8f0c5291159d7fbc226d9`
- base: stock `JV6T-14C094-AD.VBF` (sha `1569cde589ec546f…`)
- Verify: `python3 work/run_to_rs/48_verify_ignforce.py` → ALL CHECKS PASSED
  (block CRC-16, file CRC-32, internal sum8, OEM-diff 0 unexpected bytes, cave
  re-disassembly from rebuilt image, hook target, replayed setter call + return).

## What it does
Hooks the Ignition_Status setter call at **0x4BED2** (`e_bl 0x000fbdd4`) inside
the generic TX packer FUN_0004B7B0. When armed, the cave overwrites the value arg
`r4` (loaded from 0x40002F07, the Ignition_Status source) with a poke-chosen byte,
then replays the setter and returns. Shapes ONLY the outgoing 0x17E signal — the
internal ign_code_status (0x40002E3F) and all its other consumers are untouched.
Default OFF: enabled only when the 32-bit magic word matches.

Also carries the proven peek + poke service (so we arm/verify over UDS) — same
peek cave 0x118000 / rs cave 0x119000 as the previous build. The PwPck remap is
NOT in this VBF (isolate one variable).

## Controls (poke service, req 0x726 / resp 0x72E)
- **arm word**  0x40011060  — must equal 0x5AA55AA5 to enable the force
- **force value** 0x40011064 — the Ignition_Status VAL to transmit:
      4 = Run,  1 = Off,  2 = Accessory  (VAL_ 382 Ignition_Status)
- peek to verify: read 0x40011060 / 0x40011064 and the live 0x40002F07.

## Test procedure (engine running, in P + parking brake + open air)
1. Flash the VBF. Confirm BCM boots (no safe-mode) and idles normally.
2. Read-only baseline: `peek_read.py accept`; peek 0x40011060 (expect junk≠magic
   ⇒ OFF), 0x40002F07 (expect 4=Run while running).
3. **Experiment A — force Run (the actual feature test):**
   a. poke8  0x40011064 = 0x04   (force value = Run)
   b. poke32 0x40011060 = 0x5AA55AA5   (ARM)
   c. verify on bus: 0x17E Ignition_Status stays Run (candump 17E) — clean,
      because the real BCM now transmits Run itself.
   d. press the Start/Stop button to "off". EXPECTED IF IGN IS THE LEVER: engine
      keeps running (PCM never sees Ignition_Status leave Run).
   e. DISARM: poke32 0x40011060 = 0  → next 0x17E frame returns to stock; engine
      should then shut down normally if it was only held by the forced Run.
4. **Experiment B — force Off (confirm ign is the stop trigger):**
   a. poke8 0x40011064 = 0x01 ; poke32 0x40011060 = 0x5AA55AA5
   b. EXPECTED IF IGN IS THE LEVER: engine STOPS while the button is still on.
   c. DISARM immediately (poke32 0x40011060 = 0).

## Stop / recovery
- disarm: poke32 0x40011060 = 0  (next 30 ms 0x17E frame is stock)
- or BCM reset / power cycle → arm word is junk-non-magic ⇒ OFF, all settles idle.

## Interpretation
- Engine keeps running on forced Run + button-off ⇒ Ignition_Status IS the PCM
  stop trigger for a mode-5 engine → build the real "hold Run" feature.
- Engine still stops ⇒ Ignition_Status alone is NOT sufficient; the PCM stop
  decision uses more (combination / MS-CAN / a different signal) → re-diff.
- Either way this is a CLEAN, contention-free answer, unlike the spam tests.

## Files
- cave builder:  work/run_to_rs/46_build_ignforce.py  → ignforce_blobs.json
- VBF builder:   work/run_to_rs/47_build_ignforce_vbf.py → ignforce_build_info.json
- verifier:      work/run_to_rs/48_verify_ignforce.py
- geometry: hook 0x4BED2 (e_bl 0x000fbdd4), cave 0x11B000 (72 bytes), ret 0x4BED6

## PtLatchActv force cave (added — clean test, spam was contended)
Second, INDEPENDENT lever in the SAME VBF (sha now
70627583de68a93eac77b9be93c39e78268eaebbe57b5839ec35b4e076a3a1e1).
Hooks the PtLatchActv setter at 0x4BD74 (0x360 byte0 bit1). When armed, forces
the latch bit. Isolates "does holding PtLatchActv=1 keep a mode-5 engine alive?"
free of the on-bus contention that made the spam test inconclusive.
Controls (poke):
  - ptl arm word   0x40011068 == 0x5A5AA5A5 to enable
  - ptl force bit  0x4001106C : 1 = hold PtLatchActv asserted (block 1→0),
                                0 = force released
Test: engine running, poke8 0x4001106C=1, poke32 0x40011068=0x5A5AA5A5, press
button off → engine keeps running ⇒ PtLatch IS the lever. Disarm poke32
0x40011068=0. Builder work/run_to_rs/49_build_ptlatch.py → ptlatch_blobs.json.
Geometry: hook 0x4BD74 (e_bl 0x000fbdd4), cave 0x11B080 (72 bytes), ret 0x4BD78.

### PtLatchActv clean-force RESULT (candump-2026-09-16_163224.log) — NEGATIVE
ptlatch cave armed, FORCE=1 (hold latched). Bus:
  0x360 PtLatchActv = 1 held the ENTIRE 9.2 s (cave worked; normally 1→0 at off).
  0x17E Ignition_Status → Off @7.157 s (button pressed).
  0x280 PwPck 5→9 (AfterRun) @7.252 s → ENGINE STOPPED (95 ms later).
CONFIRMED by clean firmware force (not spam): holding PtLatchActv=1 does NOT keep
a mode-5 engine alive. PtLatch is definitively NOT the lever — the earlier
contention caveat is now closed; both the spam AND the clean force agree.

Both single BCM levers (Ignition_Status, PtLatchActv) now DISPROVEN by clean
firmware force. Next possible clean test: arm BOTH caves together (Ign=Run AND
PtLatch=1) to check if the stop needs the pair. If that also stops → no BCM
status combination holds a mode-5 engine; only PCM RemoteStarted mode does
(PCM-owned, not BCM-settable) — closing the BCM-only approach.

### ★★★ BOTH-CAVE + FULL-BUS ANALYSIS — BCM-only approach CLOSED ★★★
User armed BOTH caves (Ign=Run AND PtLatch=1): engine STILL STOPPED.
Then exhaustively decoded EVERY BCM→ECM signal that changes at a normal shutdown
(work/run_to_rs/50_,51_*.py) and cross-checked each against the RS capture. The
"keep-running" lever MUST hold its RUN value during RS (engine runs w/ ign off).
Result table (normal run→stop  vs  RS-run value):
  Ignition_Status   4→1   RS=1  (RS shows the STOP value — not the holder)
  PtLatchActv       1→0   RS=0  (RS shows the STOP value — not the holder)
  PwMdeExten        7→3   RS=1  (neither)
  EngOff_T_Actl     timer       (counter)
  CarMode/PowerModeQF/StrtInhbt/FuelPumpStatus/EngRun_D_Req*/StopStrtButtn/
    WakeUpMode — all UNCHANGED at stop or =0.
NO BCM-transmitted signal holds its RUN value during RS. During genuine RS the
BCM sends the SAME shutdown values (Ign=Off, PtLatch=0) as a normal key-off, yet
the engine runs. ⇒ The run/stop difference is NOT in any BCM→ECM CAN signal; it
is entirely PwPck (0x280) = the PCM's OWN mode (8 RemoteStarted vs 5 Running),
which the PCM sets via its own crank/RS entry. The BCM cannot make the engine
keep running by shaping any signal or combination.

CONCLUSION (evidence-complete): "engine keeps running with ignition dropped from
the BCM" is NOT achievable by BCM firmware alone. It requires the PCM to be in
RemoteStarted mode, which only the PCM enters (its crank handshake). Options:
 (1) drop this goal on the BCM; deliver the interior features (dark cluster,
     audio, locks, gear-block) which are BCM/MS-CAN and do not need it;
 (2) pursue the PCM side (analyze/modify PCM firmware, or trigger real RS entry),
     a separate project with re-crank risk.
The ignforce/ptlatch VBF remains a validated, reversible signal-shaping harness
if other TX signals ever need a clean sustained-value test.

## ★★ ON-VEHICLE RESULT (candump-2026-09-16_162241.log) — NEGATIVE, decisive ★★
Cave armed with FORCE=Run(4); operator pressed ignition OFF. Bus shows:
  0x17E Ignition_Status = Run(4) held the ENTIRE 4.8 s (incl. after engine stop)
    → the cave WORKED: normally 0x17E flips to Off at key-off; it stayed Run.
  0x0C8 PwMdeExten 7→3 @1.741 s  → BCM internally registered the key-off.
  0x280 PwPck 5(Running)→9(AfterRun) @1.849 s → ENGINE STOPPED.
CONCLUSION: a clean sustained transmitted Ignition_Status=Run did NOT keep the
engine running. **Ignition_Status is a status mirror, NOT the PCM stop lever.**
Same category as PtLatchActv (also disproven). Neither single BCM-shaped signal
is the PCM's run/stop command.

### Strategic implication (honest)
Both individually-forceable BCM→PCM signals (PtLatchActv, Ignition_Status) are
DISPROVEN as the stop trigger. And note PwMdeExten (0x0C8) derives from
ign_code_mirror 0x40002E41 — i.e. every shutdown-correlated BCM signal is a
projection of the SAME internal ign_code. The PCM stopped while seeing Run on
0x17E, so its stop decision is NOT keyed to any one of these mirrors.
The RS captures remain the only case where engine runs with ign off, and there
the discriminator is PwPck=8 (RemoteStarted) — a PCM-OWNED mode the BCM cannot
set. So "engine runs with ignition dropped" fundamentally requires putting the
PCM into RemoteStarted, which only the PCM's own RS-entry (crank handshake) does.
Shaping BCM status mirrors cannot achieve it. Next real lever, if pursued, is the
BCM→PCM RS-ENTRY REQUEST (make the PCM enter mode 8 itself), not status mirrors —
that is the crank/RS-request path (DriverCrankingReq 0x150 / RStrtCPP), and it is
PCM-behaviour-dependent (may re-crank a running engine). High risk; needs the
PCM side. This closes the "shape a BCM status signal" line of attack.

## PCM-Wakeup HOLD cave (wakehold) — THE real lever test
Added to the SAME VBF (sha 09c737980ec83827f53bac56fb787a878cd06e7b0bfbcac6faac77e5a40bfe71).
Hooks the PCM-Wakeup emitter FUN_000B7C0A at the ign_code_status load (0xB7C0E).
When armed, forces the ign view to 7 (>=6) so the emitter ALWAYS takes the HOLD
path -> PCM-Wakeup flag (0x40003D14/D15 bit7) stays asserted even after the
button drops ignition -> PCM keeps its own power relay latched -> engine keeps
running (cluster goes dark from the real ign drop; PCM stays alive).
Controls (poke):
  - wake arm word 0x40011070 == 0xA55AA55A to enable ; anything else = OFF
Geometry: hook 0xB7C0E (e_lbz r7,0x2e3f(r7)), cave 0x11B100 (58 bytes), ret 0xB7C12.

TEST (engine running, P, brake, open air):
  poke32 0x40011070 = 0xA55AA55A     # ARM wakehold
  press Start/Stop OFF
  -> if engine KEEPS RUNNING with ignition/cluster off = PCM-Wakeup IS the lever.
  DISARM: poke32 0x40011070 = 0  (or BCM reset). On disarm, next tick sees real
  ign_code < 6 -> wakeup clears -> PCM unlatches -> engine stops normally.
NOTE: this holds wakeup indefinitely while armed. To stop the engine, DISARM.
If the engine does NOT keep running, the physical pad is driven from a different
flag than D14/D15 bit7 and we trace the pin driver next.

### wakehold RESULT (candump-2026-09-16_170356 + 54_wake_flag_monitor) — NEGATIVE, decisive
Flag monitor (engine off, ign on->off, wakehold ARMED):
  ign_code 6->3->2, but D14 bit7 AND D15 bit7 held = 1 the entire time
  (other bits dropped normally, e.g. D14 C8->88). => cave WORKS: it holds the
  PCM-wakeup flag asserted through ignition-off.
Running-engine test (candump 170356, wakehold armed): engine STILL STOPPED, with
a shutdown fingerprint byte-identical to normal key-off (PwMdeExten 7->3, Ign->1,
PwPck 5->9, ~40 ms spacing).
CONCLUSION: holding the PCM-wakeup flag does NOT keep a running engine alive. The
wakeup output only WAKES/starts the PCM; once self-latched the PCM owns its power
and decides shutdown internally from its own ignition determination (matches the
user's wiring-diagram model: PCM latches its own power relay).

THREE independent disproofs now converge:
  1. full HS-CAN bus: during RS every BCM->ECM signal is at shutdown value, engine runs.
  2. ignforce+ptlatch caves: sustained Ign=Run / PtLatch=1 -> engine stops.
  3. wakehold cave: PCM-wakeup flag held high -> engine stops.
=> The run/stop decision is INSIDE THE PCM. Only PwPck (PCM mode 8 RemoteStarted
   vs 5 Running) differs, and the BCM cannot set it. "Engine runs w/ ignition
   dropped" requires PCM RemoteStarted mode = PCM-side only (real RS-entry crank
   handshake). NOT achievable from BCM firmware. BCM-only approach CLOSED for good.

The full peek/poke + ignforce/ptlatch/wakehold VBF remains a validated, reversible
signal/flag-shaping harness (sha 09c737980ec83827...) if ever needed for other
clean sustained-value tests.

## ★★★ BCM ignition-OFF cave (ignoff) — the BUTTON-CONFOUND-FREE test ★★★
KEY INSIGHT (user, from wiring): the Start/Stop button has TWO switches - one to
BCM only, one wired BCM+RFA+PCM (PCM "Crank Detect"). Pressing the real button
signals the PCM DIRECTLY, so every prior "engine stopped" test was confounded -
we never tested a BCM-only ign-off in isolation.

This cave makes the BCM go ignition-OFF purely in software (no button), leaving
the PCM crank-detect wire untouched. Hooks ign_code_commit_epilogue @ 0x6A69A
(the FINAL per-tick writer of ign_code_status 0x40002E3F + mirror 0x40002E41).
When armed, forces r5 = FORCE value before the two stores -> BCM commits that
ign_code every tick -> whole BCM chain (cluster, wakeup, CAN Ignition_Status)
goes to that state, driven internally.
Controls (poke):
  - ignoff force val 0x4001107C = ign_code to commit (e.g. 2=Acc, 1/0=Off)  SET FIRST
  - ignoff arm word  0x40011078 = 0x5AA5A55A to enable ; anything else = OFF
Geometry: hook 0x6A69A (e_lis r3,0x4000), cave 0x11B140 (40 bytes), ret 0x6A69E.
VBF sha a828e8e7144b5ee28ee06cc7fe4d2ae800b97ed7319a56057a3dcb7290cf4a19.

TEST (engine running, P, brake, open air):
  poke8  0x4001107C = 0x02          # commit ign_code = 2 (below Run)
  poke32 0x40011078 = 0x5AA5A55A    # ARM -> BCM ignition drops, NO button
  -> Engine KEEPS running = a BCM-only ign-off does NOT stop the engine; the
     earlier stops were the button->PCM crank-detect wire. HUGE: RS goal viable.
  -> Engine STOPS = PCM stops on BCM ign-off too (proven w/o the button confound).
  DISARM: poke32 0x40011078 = 0  -> real ign_code passes through -> normal.
Try force vals 2, then 1, then 0 if 2 has no effect. Cluster should go dark when
armed (real ign drop). Watch PwPck on 0x280 for engine state.

### ★★★ POKE-INDUCED STOP (candump-2026-09-16_181757) — BUTTON CONFOUND DISPROVEN ★★★
Engine running (PwPck=5). Poked 0x40002E3F (ign_code) 7->2 via peek/poke svc.
NO button pressed, PCM crank-detect wire NEVER touched. Exact timeline:
  22.360  0x17E Ignition_Status 4(Run)->1(Off)   [caused by the poke]
  22.496  0x280 PwPck 5(Run)->9(AfterRun)         [ENGINE STOPS, 136 ms later]
  22.521  0x0C0 d0 -> 0000                          [ECM engine data drops]
  22.560  0x17E ->4 (supervisor snaps ign back)    [dash stays lit]
  22.713  PwPck 9->5 then 23.492 ->2 (Ready)        [settles off]
=> A pure BCM ignition drop, over CAN, stops a running engine. The button's
   direct wire to PCM crank-detect is NOT what was stopping the engine. Confound
   DISPROVEN: the PCM stops because it sees the BCM's ignition leave Run on HS-CAN.

Frames that moved at this stop (BCM-TX): 0x17E (Ign 4->1), 0x0C8 (PwMdeExten 7->6),
0x360 (PtLatch 1->0), 0x150, 0x260, 0x290. => PCM tracks ign via MULTIPLE frames
derived from ign_code, not 0x17E alone. That is why the ignforce cave (which held
ONLY the transmitted 0x17E byte while internal ign_code still dropped) failed:
0x0C8 PwMdeExten and others still betrayed the ignition drop.

RECONCILED MODEL:
 - PCM in mode 5 (Running): stops the instant its ignition view leaves Run, where
   "ignition view" = ign_code propagated over 0x17E AND 0x0C8 (>=both).
 - PCM in mode 8 (RemoteStarted): ignores ignition-off entirely (RS capture).
 => "engine running + dash dark" is the mode-8 behaviour and is NOT reachable by
    dropping global ignition (that stops the engine, mode 5). The achievable path
    is DECOUPLING: keep ign_code=Run (PCM happy, engine runs) and darken ONLY the
    interior modules (IPC/audio/climate) via their own MS-CAN interior power-mode,
    a different consumer than the HS-CAN ignition the PCM watches. Trace that next.

## ★★★ MS-CAN interior-RS cave (msrs) — dark dash, engine ALIVE ★★★
USER STRATEGY: don't fool the whole BCM. PCM is on HS-CAN; interior modules
(IPC/HVAC/audio) are on MS-CAN. Hook ONLY the CAN1 TX walker and rewrite the
interior power-mode frame to RS/dark values -> HS-CAN 0x0C8 (PCM's copy) untouched
-> ign_code stays Run -> engine keeps running, while IPC/HVAC/audio see RS.

Hooks the periodic TX walker FUN_000FC2F6 @ 0xFC440 (same one rke-lock uses;
mbreg r29 = mailbox CS; displaced se_extzh r7 ; se_sth r7,0x0(r29)). Gated on
r29 == CAN1 MB5 CS 0xFFFC40D0 (frame 0x80 BCM_m_FrP05). When armed, rewrites the
power field d2 (0xA(r29)) and its mirror d5 (0xD(r29)) low-5-bits to 1
(KeyRecentlyOut = the genuine-RS dark value; normal-run=7). Wire byte layout per
docs/ign_powermode_0x80.md (on-wire capture; d2 field + d5 mirror; AGENTS §8).
Controls (poke): arm word 0x40011080 = 0xA5A55A5A to enable ; else OFF.
Geometry: hook 0xFC440, cave 0x11B180 (108 bytes), ret 0xFC444.
VBF sha 8d24f72f84c4c541f9e57ccca45f55bb3e92d70768d2c1a15888cfdfb8b76eff.

TEST (engine running normally, P, brake):
  poke32 0x40011080 = 0xA5A55A5A    # ARM interior-RS on MS-CAN only
  -> cluster should go dark / audio+climate to RS state; engine KEEPS running
     (HS-CAN ign untouched). This is the decoupled dark-dash-engine-alive path.
  DISARM: poke32 0x40011080 = 0  -> interior returns to normal. Fully reversible.
NOTE: MINIMAL build = 0x80 power-field only. If cluster doesn't fully darken, add
0x2A0 ElPowerStatus / 0x300 PowerSystemStatus / 0x250 illum in a follow-up.
Since can1(MS) is DOWN on the bench, effect is observed on the physical cluster.

### ★★★ msrs RESULT — WORKS. Dash dark + engine running (decoupled) ★★★
User armed 0x40011080=0xA5A55A5A on a normally-running engine: CLUSTER WENT DARK
(IPC thinks ignition just off) while the ENGINE KEPT RUNNING. HS-CAN untouched ->
ign_code stayed Run -> PCM never saw ign-off. The MS-CAN-only interior spoof is
PROVEN. Remaining: audio (APIM/ACM) still plays -> gates on a different signal
than 0x80 power-mode. Next: spoof the full RS interior suite (audio + climate +
RS-signaling frames) on the same CAN1 walker.

## ★★★ msrs v2 — FULL RS interior suite (multi-frame, diff-derived) ★★★
USER insight: audio (APIM) hangs off IPC; must fool IPC it's in RS MODE, not just
ign-off. Derived exact edits by diffing genuine-RS MS-CAN (mscan_remote_start.log)
vs normal-running MS-CAN (candump-2026-09-16_185603.log). Only STABLE RS-state
bits touched; live counters/safety fields (0x241 d7 wheel-cnt, 0x415 d3 steering
torque) left ALONE. Same CAN1 walker hook 0xFC440, mbreg r29=CS; per-frame CS gate.
Edits (payload dN at 0x8+N(r29)):
  0x80  (mb5,  CS FFFC40D0): d1|=0x80(RS flag); d2=0x80(RS pwr-mode; norm 06);
                             d5=0x00(mirror; norm 06)
  0x295 (mb26, CS FFFC4220): d6=0x00(norm 24); d7=0x0C(norm 12)   RemoteStrt state
  0x2A0 (mb27, CS FFFC4230): d0|=0x40(RS flag); d5=clr14 set20 (ElPowerStatus 54->60)
  0x415 (mb40, CS FFFC4300): d6&=~0x20 (PwPck_D_Stat RS nibble 2C->0C = RemoteStarted)
Controls: arm word 0x40011080 = 0xA5A55A5A to enable ; else OFF.
Geometry: hook 0xFC440, cave 0x11B180 (248 bytes), ret 0xFC444.
VBF sha 16c18af3bd198ae300c19361db706456bc4c46ef79c3aea65575f50edd0fe6ef.

TEST (engine running, P, brake): poke32 0x40011080 = 0xA5A55A5A -> IPC should
enter RS MODE (dark + RS indication), audio suppressed via IPC, engine keeps
running (HS-CAN untouched). Disarm: poke32 0x40011080 = 0.
If audio still plays: APIM may need a HS-CAN or direct signal too; capture APIM's
own rx during real RS to extend. 0x241 RStartCtrl deliberately not forced (its
diff byte d7 is a live counter; if needed, force d6 bit1..2 = RStartCtrl_D_Cmd).

### msrs v3 - added 0x3A0 Ignition_Status, dropped 0x415 (candump-190155 analysis)
Cave-enabled capture (candump-2026-09-16_190155) vs genuine RS: 0x80 and 0x295
matched RS EXACTLY on the wire, 0x2A0/0x415 partial. But IPC still acted ign-off
not RS. Root cause via full-bus RS-vs-normal stable-diff: 0x225/0x2E0 (RS-diff)
are IPC-SENT (IPC_m_FrP), 0x2F0 HVAC-sent = OUTPUTS of IPC/HVAC in RS, not inputs.
The BCM->IPC input we MISSED = 0x3A0 d0 Ignition_Status: normal 0x41(Run) -> RS
0x11(Off). Cave left it at Run so IPC saw contradiction (0x80=RS-ish, 0x3A0=Run)
and fell back to plain. 0x415 d6 RS vals (1C/2C/4C/8C)=rolling indicator not stable
nibble -> forcing made garbage -> DROPPED.
v3: 0x80(mb5) d1|=80,d2=80,d5=00; 0x295(mb26) d6=00,d7=0C; 0x2A0(mb27) d0|=40,
d5=clr14set20; 0x3A0(mb36) d0 hi-nibble 4->1. 0x3A0=BCM CAN1 TX mb36 CS 0xFFFC42C0.
Arm 0x40011080=0xA5A55A5A. cave 0x11B180 (252B).
VBF sha 49281033ae33cbfae08c06b92f0b276762d5f3a0da4079b73bb7618d41306d79.

### msrs v4 - reproduce FRESH RS capture exactly (candump-190430)
Prior versions used mscan_remote_start.log which DISAGREED with the fresh
same-session RS capture on 0x80/0x2A0 (stale). v4 uses candump-2026-09-16_190430
(fresh, this session) as sole ground truth (AGENTS §8), forcing each stable-diff
byte to its EXACT RS value across all 6 RS-named frames:
  0x80 (mb5):  d1=83 d2=01 d5=01 d7=02
  0x241(mb19): d6=7F
  0x295(mb26): d6=00 d7=0C
  0x2A0(mb27): d5=50
  0x3A0(mb36): d0=11 (ign Run->Off)
  0x415(mb40): d2=19 d6=8C
Arm 0x40011080=0xA5A55A5A. cave 0x11B180 (352B).
VBF sha 2b6a197363bef1939d109a71633030dbed2e8ca629240337014f67dc06d2ee0e.
If IPC STILL only shows ign-off: the RS-mode trigger is likely NOT a steady MS
signal but an EVENT/handshake (RStartCtrl_D_Cmd strobe on 0x241, or an HS-CAN
signal), OR IPC gates RS on the RFA/PATS remote-start authorization it did not
receive because no real fob RS occurred. Next: capture the RS ENTRY transient
(normal->RS transition) not just steady-state, to catch the trigger event.

### msrs v5 - field-precise via firmware frame-image map (FIXES lights bug)
Reconciled wire diffs against net_frame_maps.json + tx_signal_dict.json (firmware
frame-image field map). Found: DBC byte numbers unreliable; PwMdeExten is really
0x80 d5 low5 (src 0x40002E41), ign_code 0x80 d2 low5. Bytes I forced in v4 that
had NO firmware field = LIVE data: 0x2A0 d5 (steering angle) caused the lights/
indicator glitch; 0x241 d6/7 (wheel counts) and 0x415 d2/3/6 (sensor) did nothing
for RS -> ALL DROPPED. v5 forces ONLY real RS fields, masked (preserve other bits):
  0x80 d1 bit7=1(RS flag); d2 ign_code low5=1; d5 PwMdeExten low5=1
  0x295 d7 low5=0x0C (RS state)
  0x3A0 d0 hi-nibble Run->Off
Climate already entered RS in v4. If dash STILL not RS after v5: IPC RS-mode likely
needs the RS-ENTRY event/handshake (RStartCtrl_D_Cmd strobe or RFA/PATS authoriz),
not steady state -> need normal->RS TRANSITION capture to catch the trigger.
Arm 0x40011080=0xA5A55A5A. cave 0x11B180 (200B).
VBF sha 6daa30542384f94a3edf5e7e0b3f0436ed13b4b1ff5493e6dd451445c749593e.

### msrs v5 VERIFIED complete — dash RS is NOT a steady-state MS signal
Exhaustive check (candump-192128 armed-window vs both RS caps, field-masked via
firmware frame map): every wire byte that differs RS-vs-normal AND agrees across
both RS caps AND falls inside a real BCM firmware field = EXACTLY what v5 already
sets (0x80 d1b7/d2ign/d5PwMdeExten, 0x295 d7 low5=0C, 0x3A0 d0 ign->Off). All
other RS-differing bytes (0x270 d1, 0x295 d6, 0x300 d2, 0x110, 0x060, 0x1A4,
0x2A7...) are OUTSIDE firmware field masks = live/RX relay data, not RS state.
Our cave reproduces 0x80 ign=1/PwMdeExten=1 perfectly on the wire (confirmed
candump-192128 t=5.2-21.1s), climate enters RS, but the DASH does not.
=> CONCLUSION: the IPC's RS-screen is NOT driven by any steady-state MS-CAN power
signal. It is latched on the RS-ENTRY EVENT (RFA/PATS remote-start authorization
handshake, or PCM PwPck mode-8 on HS-CAN 0x280/0x415, or an RStartCtrl command
edge). Steady byte-matching cannot reproduce an event-latched display state.
NEXT: capture the normal->RS TRANSITION on can1 (start candump, THEN fob-start)
to catch the trigger frame/edge; and/or check if IPC reads HS-CAN PwPck. Climate-
in-RS via MS spoof is DONE and shippable as its own feature.

### REPLAY EXPERIMENT (candump-193129) — reframes the problem
User silenced BCM + replayed the FULL RS dump -> IPC showed RS banner + lamp icon.
Analysis: RS-replay vs normal differs in 45 FRAMES / 88 stable bytes across the
WHOLE bus - not a few BCM signals. Frames differing incl many NON-BCM senders:
IPC own frames (0x090,0x0A0,0x160,0x255,0x2C0,0x2E0,0x310,0x345), HVAC (0x180,
0x190,0x2F0), PDM (0x130,0x505), DDM (0x2B0,0x504), GPSM (0x465-467), RFA.
=> The replay works because it presents a COHERENT whole-bus RS world where every
module already shows RS. Our BCM-only cave can set BCM frames but the REAL IPC,
HVAC(now RS via us), PDM, DDM, GPSM keep broadcasting their non-RS self-state, so
the world is INCOHERENT and the IPC won't latch its RS banner.
Field-masked check: among BCM frames, only 0x80(ign/PwMdeExten), 0x295 d7, 0x3A0,
+ 0x3A d3(cruise-set, live) / 0x1E0 d4 are real fields; none is a single 'RS mode'
trigger. The IPC RS banner is a WHOLE-BUS gestalt, likely keyed on frames from
modules we cannot spoof from the BCM (or on the RS ENTRY handshake).
CONCLUSION: climate-in-RS from BCM MS-spoof WORKS and is shippable. Full dash RS
banner is NOT reachable by editing BCM TX frames alone - it needs the other
modules' RS state too (whole-bus), which only a real RS entry (PCM mode-8 + RFA
authorization) produces. Matches the earlier engine-side conclusion: genuine RS is
a system state, not a BCM broadcast.

### ★★★ BREAKTHROUGH: IPC RS banner is EDGE-latched idle->RS (candump-193129 bisect) ★★★
BCM-only replay (candump-193129_BCM_only.log) DID show RS banner => trigger is
ENTIRELY in BCM frames, reproducible from firmware. Bisect: min5 (0x80,0x295,
0x2A0,0x3A0,0x415) shows banner; but ONLY when IPC comes FROM DARK/idle. User:
"IPC has internal state machine, allows banner only from idle not from ignition-
on. A and B show nothing until IPC goes dark, then both display banner."
=> The IPC latches RS banner on the DARK->RS transition edge, never a direct
ign-on->RS jump. Our cave asserts ign-off + RS signals SIMULTANEOUSLY, so IPC
reads plain ign-off (darkens) and never sees the RS-entry edge.
FIX = SEQUENCE (this is what RS_Force_Mode enum was for):
  Phase 1 (on arm): drive ONLY ign-off (0x80 d2 ign=1, d5 PwMdeExten=1, 0x3A0 d0
    Run->Off) with RS signals still NORMAL -> IPC darkens to idle.
  Phase 2 (after ~N walker frames, IPC settled dark): ALSO assert RS-active
    signals (0x80 d1 bit7 RS-flag, 0x295 d7, 0x2A0) -> IPC sees idle->RS edge ->
    BANNER. Frame counter in scratch RAM; 0x80 packs ~60ms so ~50 frames=3s.

### ★★★ RS BANNER FULLY SOLVED — entry choreography (sims 59/60) ★★★
Genuine RS banner is EDGE-latched by the IPC and needs the full entry sequence,
all reproducible from BCM MS-CAN frames:
  1. IGN OFF (dark state)  -> IPC goodbye animation -> dark/idle
  2. DRIVER DOOR ajar pulse on 0x3A ONLY (d0 A2->A0, d1 83->03; src cell E45)
     -> open then close. THIS is the clean trigger (banner, NO puddle lamp).
  3. Assert full RS steady state -> IPC shows RS banner.
Proven: sim 59 (replay real 202837 ign-off+door then RS) = banner+lamp; sim 60
door-isolate --door 3A = banner WITHOUT lamp. The puddle lamp comes from 0x1B0
(cells E4C/E44/E47); 0x3A door-ajar (cell E45) feeds ONLY 0x3A+0x290 -> clean.
Dark state = candump-2026-09-16_202837.log end; RS state = candump-193129_BCM_only.
=> CAVE DESIGN (RS_Force_Mode sequencer on CAN1 walker 0xFC440, frame-counter in
scratch): on arm walk phases by counting 0x80 packs (~60ms):
  P1 DARK  (~N1 frames): force ign-off fields (0x80 ign/PwMdeExten, 0x3A0)
  P2 DOOR-OPEN (~10 frames): also force 0x3A d0=A0 d1=03
  P3 DOOR-CLOSE(~10 frames): 0x3A back to A2/83
  P4 RS HOLD: force full RS steady set (the 18-frame semantic edit table)
  Disarm -> all pass-through -> normal.
Tools: 57/58/59/60 sims; dark_state_frames.json, rs_banner_frames.json.
