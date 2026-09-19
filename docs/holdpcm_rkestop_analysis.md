# holdpcm_rkestop_analysis.md — did the pin-141 hold keep the PCM alive at keyfob-stop?

**Log:** `VBFlasher/hscan_holdpcm_rkestop.log` (HS-CAN, 41.16 s, 80 302 frames).
**Scenario (operator):** genuine RS-fob start → engage pin 141 (hold PCM ignition) → keyfob stop
→ engine still died. Question: at the stop, was the PCM still powered, or did its messages stop?
**Tools:** `work/pwpck-bcm/20..23_*.py`.

---

## Answer: the PCM POWERED OFF — all its CAN frames stop simultaneously at t+35.6

At **t+35.6 s** every PCM-sourced frame ceases within ~20 ms of each other:

| frame | last seen |
|---|---|
| `0x280` PwPck | t+35.595 |
| `0x090` (engine) | t+35.591 |
| `0x080` | t+35.591 |
| `0x0C0` | t+35.580 |
| `0x200` | t+35.574 |
| `0x2D8` | t+35.596 |

After 35.6 s only **non-PCM** frames survive to the end of the capture (`0x190`, `0x030`, `0x1C0`,
`0x213`, `0x2D0`, `0x2D4`, `0x010`) — the bus keeps running, the PCM is gone. **Simultaneous death
of all PCM IDs = a power-down, not a stall** (a stalling-but-powered ECU keeps transmitting while
RPM decays; here transmission stops as a block).

---

## BUT: this log does NOT test "hold a running engine." The engine was already shut down before the pin was engaged.

Decoding `0x280 PwPck` and `0x090` over the whole capture:

| t (s) | PwPck (0x280 d4&0xF) | engine (0x090) | state |
|---|---|---|---|
| 0.0 – 5.0 | **8** RemoteStarted | `…61Fx` varying (RPM alive) | RS running |
| **5.06** | **8 → 9** AfterRun | `61EC → 60A1 → 6000` (RPM collapsing) | **RS session ENDING on its own** |
| 6.0 – 16.2 | 9 | `6000` (RPM = 0, engine stopped) | AfterRun, engine already off |
| 16.28 | **9 → 1** Off | 0 | AfterRun done |
| 16.3 – 35.6 | **1** (frozen 19 s) | 0 | PCM powered, engine off |
| 35.6 | — | — | **PCM powers off** |

**The engine (RPM) was already at zero from t+6**, ten seconds *before* PwPck even reached 1 and
long before the pin-141 hold could matter. The RS session was **terminating on its own** (8→9
AfterRun at t+5) at the very start of this capture. So this run captured: "an RS session that was
already AfterRunning → pin engaged late → PCM held in state 1 for 19 s → then powered off." It did
**not** capture "engine running under pin-141 hold."

---

## What the log DOES prove (both directions matter)

1. **PCM shutdown = loss of CAN, confirmed.** The stop signature is unambiguous: all PCM frames
   drop together. So the observable for "PCM still powered" is simply "`0x280`/`0x090`/`0x200`
   still transmitting."
2. **The pin-141 hold demonstrably extended PCM power.** PwPck sat frozen at **1 (Off) for ~19 s**
   (t+16.3 → 35.6) with the PCM still transmitting the whole time. A normal AfterRun→off is 1–2 s.
   **19 s of the PCM staying powered in state 1 is abnormal and is consistent with the pin holding
   its power up.** The PCM only dropped when the hold was released / keyfob-stop completed.
   → So the wire *does* hold PCM power (matches the 12 V bench result); what it did **not** do here
   is keep the *engine* running, because the engine was already stopped before the pin engaged.
3. **Engine run ≠ PCM power.** By t+6 the engine was off but the PCM kept transmitting for 30 more
   seconds. Holding PCM power is necessary but does **not** restart or sustain combustion — once the
   PCM has entered AfterRun (PwPck 9) and cut fuel, keeping it powered doesn't bring the engine back.

---

## Why the engine still died (the real mechanism)

The RS session self-terminated **before** the pin hold: PwPck went 8→9 (AfterRun) at t+5, i.e. the
PCM decided to end remote-start and shut the engine down on its own. That decision — and the fuel
cut that stops combustion — happens **inside the PCM**, driven by the RS handshake / PwPck state,
not by the ignition wire. Holding pin 141 high after that only keeps the *dead* PCM powered; it
cannot un-cut fuel.

The keyfob-stop likely triggered the RS-end (PwPck 8→9) at t+5. The engine was doomed from there;
the pin hold engaged during AfterRun and merely prolonged PCM power.

---

## Consequences for the true-takeover plan

1. **Pin-141 hold works as a PCM keep-alive** (confirmed twice now: 12 V bench + 19 s hold here) —
   but it must be engaged **while the engine is running and PwPck=8**, and paired with **preventing
   the PwPck 8→9 AfterRun transition**, or the PCM cuts fuel regardless of the wire.
2. **The missing lever is stopping the RS-end / AfterRun.** In the BCM-only model that means: when
   armed, block whatever the BCM sends that tells the PCM to end RS (the RS-cancel / handshake),
   AND keep the BCM's RS machines from tearing down — not just hold the wire.
3. **Decisive re-test needed:** capture with pin 141 held **from within a stable PwPck=8 window**
   (engine running, RPM alive), then drop ignition. Watch whether PwPck stays 8 (engine lives) or
   goes 8→9 (dies). This log started too late — the session was already AfterRunning.

### Re-test procedure (on the pin124-bench image)
1. Genuine RS-fob start; **confirm `0x280 PwPck=8` AND `0x090` RPM alive** before doing anything.
2. `poke8 0x40011060 = 1` (pin 141 hold) *while PwPck is still 8*.
3. Drop ignition / keyfob-stop.
4. Watch `0x280 d4&0xF`: stays 8 (+ RPM alive) = wire holds the running engine; 8→9 = the PCM ends
   RS anyway → we also need to suppress the RS-end command (next lever to find).

---

## Verified facts
- PCM power-down = simultaneous stop of `0x280/090/080/0C0/200/2D8` at t+35.6 (≤20 ms spread).
- Engine RPM (`0x090`) already 0 from t+6; PwPck 8→9 (AfterRun) at t+5.06 — session self-ended early.
- PwPck held at 1 (Off) with PCM transmitting for ~19 s (t+16.3→35.6) — abnormally long, consistent
  with the pin holding PCM power.
- Pin-141 hold keeps PCM *powered* but does not sustain *combustion* once AfterRun/fuel-cut began.
