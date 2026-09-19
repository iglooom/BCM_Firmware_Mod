# shutdown_suppress.md — the real engine-stop lever: suppress ImmoControlCmd_T1=SHUTDOWN on 0x150

**Root cause (from `PCM_Research/PWPCK_STATE_CHAIN.md` §11, isolated from
`hscan_holdpcm_rkestop.log` — the exact log analysed in `holdpcm_rkestop_analysis.md`):**
the engine is stopped by a **CAN command the BCM itself sends**, not by the ignition wire.

At the keyfob-stop the BCM emits `ImmoControlCmd_T1 = SHUTDOWN (6)` on `0x150` byte2, payload
bytes 3..7 **all zero** (uncredentialed). 17 ms later the PCM runs its PATS de-auth
(`FUN_80267E40`: `d0014934=0`, run-permit cleared), and the engine dies from loss of run permit
~118 ms after that — **even though the PCM wake wire (pin 141) was held high the whole time.**

This is why the pin-141 hold alone didn't keep the engine: the wire holds PCM *power*, but the
SHUTDOWN command kills PCM *run-permit* on a separate path. **The lever is the `0x150` SHUTDOWN
frame — suppress it and the BCM can no longer command the stop.**

---

## 1. The exact signal to suppress (from the doc, by elimination)

```
Frame  : 0x150   BCM_h_FrP02      (sender BCM, ~20 ms periodic)
Signal : ImmoControlCmd_T1        byte 2, bits 2..0   (SG_ 18|3@0+)
Kill   : value 6 = SHUTDOWN       observed byte2 = 0x56 / 0x76 (upper nibble varies)
Burst  : 2 frames ~20 ms apart at the stop, payload bytes 3..7 all zero
```
`RemoteStrt_T_Actl` (0x290) and `RemoteStrt_B_Falt` were **exonerated** in §11 (they change after
PwPck already moved, or are alive-bits). SHUTDOWN(6) on 0x150 b2 was the **only** PCM-visible
semantic change before the PCM reacted.

**Suppression rule (RMW low-3 only — byte2 upper bits carry `ImpactTriggerOutputBCM` b3,
`BSBattCurrent`, `VehMykey_V_LimRqMx` b7):**
```c
b[2] = (b[2] & 0xF8) | (cmd == 6 ? 0 : cmd);   // rewrite SHUTDOWN(6) -> IDLE(0); pass all else
```

---

## 2. The build (same TX mailbox as the pwpck 0x150 work)

`0x150` = HS-CAN TX mailbox **idx 2**, CS `0xFFFC00A0`, d2 at `CS+0x0A = 0xFFFC00AA`
(`work/pwpck-bcm/00_mb_index.py`). Hook the two generic FlexCAN TX packers (same sites as
acc-fix/rke-lock), gate on the 0x150 mailbox, RMW d2 low-3.

| item | value | OEM bytes |
|---|---|---|
| HOOK1 (single-frame packer, mbreg r10) | `0xFC2C2` → `e_b 0x11A400`, ret `0xFC2C6` | `5C EA 00 00` |
| HOOK2 (walker packer, mbreg r29) | `0xFC440` → `e_b 0x11A480`, ret `0xFC444` | `00 E7 B0 7D` |
| CAVE1 / CAVE2 | `0x11A400` / `0x11A480` (108 B each) | — |
| arm byte `SUP_ARM` | `0x40011061` | — |

Cave logic (round-trip verified, `work/pwpck-bcm/24_build_shutdown_suppress.py`):
```
if mbreg == 0xFFFC00A0 and *(0x40011061) == 1:
    d2 = *(0xFFFC00AA)
    if (d2 & 0x07) == 6:            # SHUTDOWN
        *(0xFFFC00AA) = d2 & 0xF8   # -> IDLE, upper bits preserved
# replay displaced OEM store(s); return
```
Arm `SUP_ARM`: **1 = suppress** SHUTDOWN (engine can't be CAN-stopped by our 0x150);
**0/other = passthrough** (default; normal stop works — the negative control).

---

## 3. Bench image + the §11 controls

**Flash:** `work/pwpck-bcm/JV6T-14C094-AD_shutsup-bench.VBF`
`sha256 cf8da3e9667d539069fb1080ce1bbbe37de22b2d33529c7e60b863d9856ac9f7`
Contains: poke/peek DID service + pin-141 hold (`0x40011060`) + SHUTDOWN-suppress (`0x40011061`).
Verified: all 3 integrity layers pass; OEM diff = 11 clusters (all expected); both caves
re-disassemble to intent; displaced instructions replayed. (`26_verify_shutsup.py` → ALL PASS.)

**Test (engine running in a genuine RS session, P + parking brake + open air):**
```bash
cd BCM/Research && . .venv/bin/activate
python3 work/rs-trigger/381_poke.py accept                                  # service alive

# POSITIVE control — arm suppression, then press fob stop:
python3 work/rs-trigger/381_poke.py write --addr 0x40011061 --value 1 --width 1
#   press fob STOP. Confirm on candump: NO 0x150 byte2 cmd=6 on the bus,
#   PwPck (0x280 d4&0xF) STAYS 8, rpm (0x090) holds -> engine keeps running.

# NEGATIVE control — disarm, press fob stop again:
python3 work/rs-trigger/381_poke.py write --addr 0x40011061 --value 0 --width 1
#   press fob STOP. cmd=6 appears, PwPck 8->9, engine stops normally.
#   (A stop that no longer works when disarmed would be a safety regression — this proves it still does.)
```
Optionally also hold pin 141 (`0x40011060 = 1`) — but §11 shows the wire is NOT the stop lever;
suppression of the 0x150 SHUTDOWN is. Test suppression alone first.

---

## 4. Caveats (from §11 — necessary, maybe not sufficient)

- **Suppressing SHUTDOWN is proven necessary but not yet proven sufficient.** Unknown until bench:
  (a) whether the BCM has a *second* stop path (it also owns the ign relay — but with the pin held /
  no relay in play this is bypassed); (b) whether the PCM has its own RS runtime limit that stops it
  anyway. The positive control above answers (a)+(b) directly.
- **Suppress the 3-bit field ONLY.** `0x150` also carries `DriverCrankingReq` (b0/b6) and other
  ECM-consumed signals; wholesale byte/frame suppression would break them. The cave touches only
  `d2 & 0x07` and only when it equals 6.
- **Security/safety:** this removes a working stop command (any HS-CAN device can stop this engine
  with a 3-bit field — stock behaviour). The negative control MUST confirm the normal stop still
  works when disarmed. Ship default-OFF; disarm poke + BCM reset both restore stock behaviour.

---

## 5. Where this fits the run→RS takeover
This is the missing lever the `hscan_holdpcm_rkestop` analysis exposed. Combined with:
- **PwPck RX fake 5→8** (`0x49842`) — BCM RS machines + IPC see RemoteStarted;
- **pin-141 hold** (`FUN_00042f50`) — PCM power keep-alive;
- **SHUTDOWN-suppress** (this) — the BCM never commands the PCM stop;
- **MS-CAN interior sequencer** (shipped) — dark dash + RS banner;

the run→RemoteStart takeover becomes BCM-only. **SHUTDOWN-suppress is the piece that keeps the
*engine* alive** (the others handle power and appearance). Bench-validate this one in isolation
first (§3), because it is the direct fix for the observed stop.

## 6. Verified facts
- SHUTDOWN(6) on 0x150 b2 is the CAN-commanded stop (§11, all-zero payload, PCM de-auth +17 ms).
- Suppress rule `b2=(b2&0xF8)|(cmd==6?0:cmd)` built at the 0x150 TX mailbox (idx2, d2 0xFFFC00AA).
- Caves 0x11A400/0x11A480, hooks 0xFC2C2/0xFC440, arm 0x40011061; round-trip + integrity verified.
