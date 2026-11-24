# Vehicle session — RS press-sequence measured end to end

**Date:** 2026-09-22. Firmware on the car: stock `JV6T-14C094-AD` + `peek` only
(sha256 `7b9ff1add5ba7250c58a330aee8ca8a5df35a43d4f91acda5a74a2adff1994fe`).
No pseudo-RS, no lockless-RS, no ACC-FIX — so everything below is **OEM behavior**.

Instrument: `work/bench/324_rs_seq_probe.py` (read-only peek).
Logs: `work/bench/logs/rs_seq_probe_*.json`, wire capture `/tmp/rs_probe_ms.log`.

**Headline: the handover design's load-bearing assumption is CONFIRMED, and one of
its premises is REFUTED. The refutation makes the build simpler.**

---

## 0. Controls

| control | result |
|---|---|
| peek known-truth / out-of-range / self-referential | PASS (probe refuses to run otherwise) |
| baseline ×2, 60 s, no fob input | **589 samples each, ZERO transitions**, both runs byte-identical |
| liveness (RKE must be seen to move) | PASS in both stimulus runs |
| independent channel agreement | peek vs MS `0x100` candump agree within one sample period |

The baseline is what makes everything below admissible: these cells do **not** move on
their own, so every transition recorded under stimulus is attributable to the stimulus.
This is the control `vehicle_session_1.md` §8.4 lacked.

---

## 1. ✅ Q1 RESOLVED — the verdict fires

`rs_seq_probe_ignoff_*.json`, engine already off, LOCK then one RemoteStart press:

```text
t=3.299  state 6 -> 7     LOCK arrives, fob ID stored
t=3.599  state 7 -> 8
t=3.999  enum 0 -> 8      RemoteStart press
t=4.099  state 8 -> 2
t=4.399  state 2 -> 3
t=4.499  state 3 -> 4     verdict 0 -> 1   <<< RS REQUEST ACCEPTED
t=4.499  rs_ignition 0 -> 0x80
t=4.699  state 4 -> 5     session_latch 0 -> 0x80
t=4.999  state 5 -> 6
t=5.499  pwpck 4 -> 8     PCM: Running_RemoteStarted
```

`PwPck → 8` is the PCM's own confirmation, not a BCM-side inference. The engine
remote-started.

**Item 1 of `native-rs-handover-plan.md` §5 is settled positive.** The design's last step
works.

## 2. ✅ Item 6 RESOLVED — native RS starts a stopped engine

The entire sequence above ran with `ign_code = 0` and `pwpck = 1` (engine off) at entry.
The OEM has no objection to remote-starting from key-off.

> ⚠ **Narrower than it looks.** Recording began ~3 minutes after shutdown, not seconds
> after. The *immediately-after-shutdown* case the handover build will actually create is
> still unmeasured. Lower risk than before, not zero — see §7.

## 3. ⚠⚠ REFUTED — `bit4` is the ROLLING COUNTER, not a second-press flag

`native-rs-handover-plan.md` §3 planned to publish "two commands differing in bit 4", and
`rs_seq_state_poke.md` §2 called bit 4 the press discriminator. **Both are wrong.**

The wire shows bit 4 toggling *within a single held press*:

```text
t=261.750  0x100 d7=68  enum=8 bit4=0
t=261.870  0x100 d7=78  enum=8 bit4=1
t=261.990  0x100 d7=98  enum=8 bit4=1
t=262.110  0x100 d7=88  enum=8 bit4=0
t=262.230  0x100 d7=78  enum=8 bit4=1
```

One button press, bit 4 going `0,1,1,0,1`. That is the rolling counter `remote_start.md`
§1 already identified in the high bits of d7 — and bit 4 is part of it.

`0x1808` / `0x1818` from the bench were therefore **two samples of the same counter**, not
two distinct press types. The static reading of cases 2/3 was correct about the *code*
(`(cmd>>4)&1` is tested); the error was inferring *meaning* — a counter bit, read as a
semantic flag. Exactly `AGENTS.md` §8 "match the firmware's internal representation, not
assumed wire semantics", applied one level too late.

**Consequence for the build, and it is a simplification:** we do not synthesize two
distinguishable RS commands. **One RS press — one enum-8 command held across several
frames while the counter varies — walks `8 → 2 → 3 → verdict` on its own.** The machine
advances on *successive frames*, not on distinct presses.

## 4. ✅ Q3 RESOLVED — state 2 does NOT self-advance

Case 2 does not test the enum, so §2 of the plan worried it might advance on any resident
command. It does not. `2 → 3` required a **new frame with bit 4 clear** (t=262.070,
immediately after the wire's `d7=88` bit4=0 at t=262.110). The transitions are driven by
frame *arrivals*, not by time.

So the sequence is frame-paced and needs no settle delays between hops — but it does need
the command to keep arriving with a varying counter.

## 5. ✅ Q2 RESOLVED — the validity flags are per-frame strobes

`0x400095E1` / `0x400095E2` rise and fall **together**, ~100 ms, once per arriving RFA
frame — visible at t=3.299/3.399, 4.199/4.299, 4.499/4.599. They are not a state the cave
must set up and hold; they are the "a frame just arrived" announce, and the existing RFA
publish cave already asserts the announce bytes.

`vehicle_session_1.md` measured ~10 ms; here it reads ~100 ms because the sampler runs at
~10 Hz. **The true width is below this instrument's resolution** — do not quote 100 ms as
the pulse width, only as an upper bound on what we can see.

## 6. 🆕 NEW — state 8 expires after exactly 3.0 s

Not previously known, and it constrains the build. From `rs_seq_probe_lock_*.json`,
engine running, three independent measurements:

| entered state 8 | left to 6 | dwell |
|---|---|---|
| 5.999 | 8.999 | **3.000 s** |
| 11.999 | 15.000 | **3.001 s** |
| 31.200 | 34.200 | **3.000 s** |

(A fourth entry left to state 7 after 1.800 s because a new LOCK press interrupted it —
correctly, not a timeout.)

So after the synthesized LOCK reaches state 8, **the RS command must arrive within 3.0 s**
or the machine falls back to 6 and the fob ID arming is lost. At ~10 Hz sampling the
figure is 3.000 ±0.1 s; treat 3.0 s as the budget and leave margin.

This is a real design constraint the plan did not have. It is also comfortably achievable:
in the measured run, LOCK→RS was 0.7 s.

## 7. Updated open items

| # | item | status |
|---|---|---|
| 1 | verdict fires from a synthesized command | **CONFIRMED for real RF presses.** Whether a *cave-published internal* command is treated identically is still untested — only the built firmware can answer it. |
| 2 | validity bytes | **RESOLVED** — per-frame strobes, §5 |
| 3 | state 2 self-advance | **RESOLVED** — it does not, §4 |
| 4 | `FUN_000aeaee` nibble clear cadence | **Moot** — we drive the machine, never poke it |
| 5 | controller tick period | still unmeasured; now less critical (the sequence is frame-paced) |
| 6 | RS from a stopped engine | **CONFIRMED**, with the ~3-minute caveat of §2 |
| 7 | **NEW** state-8 3.0 s deadline | must be respected by the build, §6 |
| 8 | **NEW** does the counter need to *vary* across frames? | Unknown. The machine advanced while the counter varied naturally. Whether a cave publishing a *constant* code advances it at all is **the new load-bearing unknown**. |

Item 8 replaces item 1 as the main risk, and it is cheap to de-risk: the publish cave
should vary the counter bits across its successive frames exactly as the RFA does, rather
than repeating one fixed value.

## 8. What this does not show

- Nothing here involves a **synthesized** command. Every transition above came from a real
  fob over RF. The cave path remains unproven.
- The lockless-RS patch was **not** installed, so the shortened `6 → 2` path it creates
  (`native-rs-handover-plan.md` §2) was not exercised.
- Only one fob was used; the fob-identity terms were satisfied trivially throughout.
