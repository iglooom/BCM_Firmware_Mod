# Running → native Remote Start takeover (`JV6T-14C094-AD`)

> **Status: vehicle-disproven and unsafe — repeated BCM transmit/restart cycles observed. Do not flash.**
>
> `hscan_runtors3.log` / `mscan_runtors3.log` show that the corrected trigger advanced into the
> ignition-Off transaction, but the BCM then entered three synchronized transmit/restart cycles while
> the fob LOCK command remained held. The application recovered when the press ended, but this is not
> acceptable behavior. The artifact has been renamed with `UNSAFE-reset-observed`, and its builder
> now refuses normal builds. The reset/restart cause has not yet been isolated; do not repeat the
> vehicle test with this image.

## Intended behavior

A single real fob LOCK press arms takeover only when all of these are true:

- engine-running bit in the decoded RFA/MS frame is set;
- key-outside bit is set;
- BCM ignition code is Run (`>= 6`);
- the unmodified BCM `PwPck` copy is Running (`5`);
- the LOCK press is a fresh edge, not a still-held RF command.

The controller then performs make-before-break sequencing:

1. Enable the fuel/ignition latch and PCM pin-141 holds.
2. Wait until both physical-output hooks have actually executed for 20 consecutive controller ticks.
   The wait has a 500-tick overall deadline and continuously rechecks the running/key/PwPck
   prerequisites. Failure before the contact pulse returns directly to OEM pass-through.
3. Inject a bounded 60-tick raw dual-contact press at the producer (`0x40518`), allowing the native
   ignition supervisor to perform the complete Off transaction.
4. While waiting for BCM Off, publish the proven dark-interior + driver-door-open mailbox image.
5. After BCM ignition is below Run and both contact debounce bits are released, enable the internal
   `PwPck 5→8` remap, publish the RS interior image, and issue the proven downstream lock strobe.
6. Wait for RKE sequence state 8 and inject the RS verdict + dirty flag exactly once.
7. Release the external fuel/ignition and pin-141 holds only after a composite native-ownership
   check succeeds: ignition code 1, post-hook PwPck 8, session latch, both relay indicators, timer
   state 3, and a strictly increasing native run timer.
8. Stop all interior/mailbox rewriting once native ownership is confirmed. The internal PwPck remap
   remains active only for the native RS session.

Exit behavior:

- Driver ignition Run during the native session immediately disables the internal PwPck remap.
- Driver Run before verdict injection returns to OEM directly.
- Driver Run after verdict injection but before native confirmation first requests native cancel,
  then removes spoof/holds.
- OEM run-budget expiry (`0x40009680` bit 22), native timer/relay loss, or firmware RSCANCEL clears
  the remap.
- A fob RS command writes verdict 0 + dirty `0xFF` + RSCANCEL, then waits for native relay teardown.
- A post-Off deadline failure enters `ABORT_HOLD`: PwPck spoof is removed, native cancel is requested,
  but physical holds remain until the driver restores Run. This is intentional anti-stall behavior.

## Hooks and caves

All addresses are specific to `JV6T-14C094-AD`.

| Purpose | Hook | OEM instruction/bytes | Cave |
|---|---:|---|---:|
| CAN0 ACC-FIX packer | `0xFC2C2` | `e_sth r7,0(r10)` / `5CEA0000` | `0x117100` |
| CAN1 ACC-FIX + trigger | `0xFC440` | displaced 4-byte pair / `00E7B07D` | `0x117400` |
| PwPck RX commit | `0x49842` | `e_stb r3,0x23A(r31)` / `347F023A` | `0x11A000` |
| RS interior/lock sequence | chained from CAN1 cave | — | `0x11C000` |
| fuel/ignition latch request | `0x452A8` | `e_lbz r7,0x3D0F(r7)` / `30E73D0F` | `0x11D000` |
| PCM pin-141 wrapper | `0x42F54` | `e_b 0x3B4D2` / `79FF857E` | `0x11D100` |
| raw dual-contact producer | `0x40518` | `e_lis r6,0x4000` / `70C8E000` | `0x11D200` |

Shared scratch is `0x40011200..0x4001121F`. The owner-image audit reports no direct references, and
this range lies in the startup-initialized scratch region established by the prior hold-output work.
All hooks replay their displaced instruction. The latch cave preserves live `r0/r3/r4`; the PCM
wrapper preserves `r5/r6` and leaves the OEM HAL argument untouched unless the hold is armed.

## Build and verification

```bash
cd /home/gl/Projects/ford/BCM/Research
. .venv/bin/activate
python3 work/run-takeover/01_audit.py
python3 -m unittest -v work/run-takeover/test_takeover_model.py
python3 work/run-takeover/02_build_caves.py
# 03_build_vbf.py now refuses by default after the vehicle reset/restart result.
# Controlled forensic reconstruction only; never use the result for another vehicle test:
python3 work/run-takeover/03_build_vbf.py --allow-unsafe-reset-artifact
python3 work/run-takeover/04_verify.py
```

Current **vehicle-disproven forensic artifact (do not flash):**

- VBF: `work/run-takeover/JV6T-14C094-AD_running-to-rs_UNSAFE-reset-observed.VBF`
- SHA-256: `6f0c992f8ff67a1a735801b7e6d1021ba442de8cb417ed3177ce4e5431aab2e0`
- internal sum8: `0xBA8D`
- application CRC-16: `0xB62C`
- RCHW CRC-16: `0x52E7`
- file CRC-32: `0xC5B3708F`
- verifier: **89 PASS, 0 FAIL**
- behavior model: **14 tests passed**

`03_build_vbf.py` accepts only the byte-exact OEM source SHA-256
`1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d`, guards every hook against
its OEM bytes, requires every cave byte to be `0xFF`, repairs sum8 → all CRC-16 values → CRC-32,
and emits `build_info.json`. `04_verify.py` independently reparses the finished VBF, verifies all
integrity layers, limits the OEM diff to declared spans, reads every hook/cave back from the rebuilt
artifact, and re-disassembles all of it under VLE context.

## First vehicle trial: trigger did not engage

`hscan_runtors.log` is a valid 35.218-second HS-CAN capture (91,379 parsed frames, 74 IDs). It proves
that the vehicle remained in ordinary key-running mode until the operator's normal shutdown:

| Relative time | HS-CAN evidence |
|---:|---|
| `0.013 s` through `29.172 s` | `0x280 d4 & 0x0F = 5` (`Running_Running`) |
| `0.079 s` through `29.079 s` | decoded `0x17E Ignition_Status = 4` (`Run`) |
| through `29.214 s` | `0x150 d2 & 7 = 0`; no non-motive-start request |
| `29.079 s` | `Ignition_Status` changes `4 → 1` (`Run → Off`) |
| `29.172 s` | `PwPck` changes `5 → 9` (`Running → AfterRun`) |
| `29.214 s` | ordinary `0x150` shutdown command `6` appears for one cycle |

There is no `PwPck=8`, no takeover-induced Off transition, and no RS start request. Therefore the
controller either never armed or returned from PREHOLD before any externally visible step. This log
cannot distinguish those cases: the trigger inputs (RFA `0x100` LOCK edge and key-outside bit) and
the target `0x3A` engine-running bit are on MS-CAN, while controller scratch and hook-seen bytes are
internal RAM.

The requested simultaneous capture closed the ambiguity. `mscan_runtors2.log` contains five complete
LOCK release→press edges at `t+14.331`, `16.371`, `18.590`, `20.335`, and `22.311 s`. At every edge:

- `0x100 d7 bit0 = 1` on a fresh edge;
- `0x100 d1 bit7 = 1` (key outside);
- outgoing `0x3A d4 bit7 = 1` (engine running);
- `0x3A0 d0 = 0x41` (Run);
- simultaneous HS `0x280 d4 & 0x0F = 5` (`Running_Running`);
- simultaneous HS `0x17E Ignition_Status = 4` (`Run`).

The captures therefore prove that every wire-visible trigger predicate passed. Static reinspection then
found the deterministic abort: the trigger gate correctly tested outgoing `0x3A d4 bit7`, but PREHOLD
revalidation tested `RKE_IMG+4`, which is RFA `0x100 d4`. That byte was `0x02` throughout the trial,
so bit 7 was clear and the next controller invocation took `PRE_FAIL`, recorded exit reason 6, and
cleared magic before any visible transition.

The replacement controller now reads byte `0xFFFC409C` (CAN1 `0x3A` mailbox d4), the same
engine-running source as the trigger gate. Independent verification checks the exact emitted VLE
instruction sequence for both reads, preventing this source-plane mismatch from recurring.

## Vehicle validation required

Static checks do not establish runtime timing or physical behavior. Capture and verify, in order:

1. Negative controls: key inside, engine off, ignition not Run, wrong PwPck, and held/repeated LOCK
   must not arm takeover.
2. Confirm pin 141 and the fuel/ignition latch remain asserted before the raw contact pulse begins.
3. Confirm BCM ignition transitions to Off while engine RPM and `0x280` remain alive.
4. Confirm the driver-door-open image occurs only during the Off transition and the lock strobe only
   after Off is accepted.
5. Confirm doors lock. Window/global-close behavior is **not claimed by static verification**: the
   implementation uses the vehicle-proven downstream `0x3A` lock strobe, not a newly validated
   replay into every BCM-native RFA consumer.
6. Confirm the native session composite becomes true, external holds release, and the engine remains
   running under BCM native ownership.
7. Confirm driver ignition Run disables the PwPck remap without stopping the engine.
8. Confirm fob RS cancel and OEM timeout both clear the remap and complete native teardown.
9. Exercise the deadline/abort path and confirm the anti-stall hold remains until physical Run is
   restored.

Do not update this document to “vehicle validated” until the corresponding dual-bus captures and
physical observations are recorded.
