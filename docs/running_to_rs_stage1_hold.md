# Stage 1: LOCK-triggered physical output hold

> **The first Stage-1 artifact is vehicle-disproven and must not be flashed.**
>
> SHA-256 `0b48bfef25cd65409b7df18e29c5264e81871dd0af67c6d10464918c524eee5f`
> omitted the CAN-walker cave's stack-frame prologue while retaining its epilogue. Every `0x3A`
> walker pass therefore loaded unrelated caller-stack words into `r0/r3/r4` and advanced `r1` by
> 16 bytes, producing immediate stack corruption and a BCM crash at startup. It is retained only as
> `JV6T-14C094-AD_stage1-output-hold_UNSAFE-stack-corruption.VBF`.
>
> V2 restores the balanced save/restore frame and independently verifies the prologue, epilogue and
> `r0/r3/r4` preservation. V2 is statically verified but not vehicle-validated.

## Scope

A fresh RFA LOCK edge arms only when all established prerequisites are true:

- `0x100 d7 bit0`: fresh LOCK press;
- `0x100 d1 bit7`: key outside;
- outgoing `0x3A d4 bit7`: engine running;
- internal ignition status is Run (`>= 6`);
- internal PwPck is exactly `5` (`Running_Running`).

While armed, the firmware applies the two already vehicle-proven holds:

- ignition/fuel-latch output mask `0x44` at hook `0x452A8`;
- PCM power pin-124 HAL argument forced to `1` at hook `0x42F54`.

It does **not** hook or modify:

- raw ignition contacts;
- internal PwPck;
- Remote Start verdict/dirty/cancel state;
- ignition, interior or door CAN images;
- lock-command, cruise-control or any other CAN payload fields.

There is only one CAN packer hook, used to observe the existing outgoing `0x3A`
mailbox. The diagnostic contains no inherited ACC-FIX `0x030` rewrite.

The hold clears on either of two independent unlock observations:

1. RFA `0x100 d7 bit1` UNLOCK; or
2. the vehicle-proven driver-door latch image `0x30 d7 bit3` first being seen
   locked (`1`) and then becoming unlocked/unlatched (`0`).

The second path is edge-qualified so an initially unlocked door cannot cancel
an arm before the LOCK action is observed. The direct RFA UNLOCK path remains
available even if the latch status never reaches locked.

Three bounded fail-safe paths also clear the hold:

- 500 observed `0x3A` gate invocations (about 30 seconds at the captured period);
- 10,000 ignition/fuel-latch hook invocations;
- 10,000 PCM-power hook invocations.

The latter two are independent of the CAN1 walker. They are invocation bounds,
not calibrated wall-clock timers, and exist only as fault-case escapes.

## Controlled vehicle test

1. Flash only the artifact whose hash is listed below.
2. Start the engine normally, put the key outside, and begin simultaneous HS/MS
   capture.
3. Press LOCK once. There should be **no ignition transition, relay click,
   contact injection, PwPck remap or Remote Start request** from this firmware.
4. Press the vehicle Start/Stop button once manually. This is the deliberate
   stimulus: BCM ignition may go Off, but the engine/PCM should remain powered
   if both holds work.
5. Press UNLOCK on the fob. The holds should clear. Be prepared for the engine
   to stop because BCM ignition is already Off.
6. Stop if the BCM clicks repeatedly, lighting flashes unexpectedly, either CAN
   bus shows repeated BCM transmit gaps, or ordinary UNLOCK does not release.

Do not perform this test while driving or where loss of engine power could be
hazardous.

## Build and verification

```bash
. .venv/bin/activate
python3 -O work/run-takeover-stage1-hold/02_build_caves.py
python3 -O work/run-takeover-stage1-hold/03_build_vbf.py
python3 work/run-takeover-stage1-hold/04_verify.py
```

Artifact:

- VBF: `work/run-takeover-stage1-hold/JV6T-14C094-AD_stage1-output-hold-v2.VBF`
- SHA-256: `eb5c0e5ef98e66b4787c81dfe60eb1711ca9deb49251c080b7a8b767a6ccdd47`
- internal sum8: `0x9355`
- application CRC-16: `0xA296`
- RCHW CRC-16: `0x52E7`
- file CRC-32: `0xB0A6974A`
- behavioral model: **8 tests passed**
- independent verifier: **68 PASS, 0 FAIL**
- OEM application diff: **650 bytes changed, 0 unexpected**

## Vehicle result (`hscan_runtors4.log` / `mscan_runtors4.log`)

Stage 1 V2 is vehicle-confirmed for its limited purpose. A LOCK edge at
`t+19.508 s` armed the holds. The operator manually moved BCM ignition Off;
HS `0x280 PwPck` remained `5` and the engine continued running. UNLOCK occurred
at `t+38.647 s`, PwPck changed `5 → 9` at `t+38.803 s`, and outgoing `0x3A d4`
engine-running bit7 cleared at `t+40.061 s` as the engine stopped. No BCM-wide
restart interval appeared: maximum aggregate BCM-TX gaps were 5.94 ms on HS and
14.93 ms on MS.

This validates only trigger, physical holds and UNLOCK release. It does not
validate any automatic ignition-Off or Remote Start transition.
