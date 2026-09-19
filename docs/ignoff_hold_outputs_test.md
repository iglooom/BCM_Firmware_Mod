# Ignition-OFF with ignition, PCM-power and fuel-pump outputs held — test-firmware design

**Status: flashed and partially successful on the vehicle.** The output-hold half works: after the
operator turns ignition Off with the real Start/Stop button, the ignition output, PCM Power,
fuel-pump output and running engine remain held. The software ignition-Off command does **not** make
the BCM leave Run. Target image: `JV6T-14C094-AD`.

This result retracts the design's claim that `0x6A69A` is the final per-tick ignition bottleneck.
`docs/run_to_rs/ign_supervisor.md` already showed that it is only one of roughly twenty writers in
the `0x6A69A..0x6B5xx` fallthrough web. Static verification proved that Hook C executed the code we
built, not that this one writer controls the running path. The physical-button success validates
Hooks A and B; a replacement software-Off mechanism must emulate the real button path or cover the
actual running-path writer, rather than patching this partial commit site.

## V3 — measured two-pulse waveform

The physical-button watch supplied the missing waveform while running:

```text
baseline          button=3 phase=3 ign=6
+4.233 s          button=2 phase=3 ign=6
+4.260 s          button=3 phase=3 ign=6
+4.414 s          button=3 phase=3 ign=3
+4.440 s          button=2 phase=1 ign=3
+4.473 s          button=3 phase=1 ign=3
+7.440 s          button=3 phase=1 ign=2
```

The physical action is therefore not a held `2`; it is two short `3→2→3` pulses separated by about
180 ms. The first pulse starts the transition, ignition reaches `3`, and the second pulse coincides
with the phase selector moving `3→1`. V3 reproduces the measured shape in supervisor ticks:

```text
2 for 3 ticks → OEM 3 for 18 ticks → 2 for 3 ticks → OEM indefinitely
```

This was the third and final patch attempt, and the vehicle result was negative: the complete V3
waveform executed and expired (`button_seen=1 expired=1 ticks=0`) while ignition stayed `6`, phase
stayed `3`, and the native decoded value stayed `3`. No V4 should continue this consumer-pointer
architecture.

A follow-up static trace found why. `0x40003BAC` has one writer, `0xB1CCA` in `FUN_000B1CC6`, which
commits a caller-supplied `in_r0` while simultaneously updating a larger companion state vector
(including ignition code, phase and several input/output fields). Therefore `0x40003BAC` is a decoded
projection of the physical event, not a sufficient causal input. Substituting only the supervisor's
`r28` view cannot reproduce the upstream state transition, even with the exact observed waveform.
The next investigation must trace the caller-supplied `in_r0` and the complete `FUN_000B1CC6`
transaction; it must not add another downstream value-remap cave.

- VBF: `work/ign-relay/JV6T-14C094-AD_ignoff-hold-v3.VBF`
- SHA-256: `f69df63c675f038cb3f72083e24514c23bb7722553c726a17628713731088ca3`
- Internal sum8: `0x8CBA`
- Hook/cave: `0x6A78A` → `0x11C180..0x11C249`
- Build: `51_build_virtual_button_v3_cave.py`, `52_build_virtual_button_v3_vbf.py`
- Verify: `53_verify_virtual_button_v3.py` → **ALL CHECKS PASSED**
- Host: `50_virtual_button_host.py` (same protocol and addresses)

Vehicle procedure after flashing V3:

```bash
python3 work/ign-relay/50_virtual_button_host.py hold
# Confirm all three physical outputs are held.
python3 work/ign-relay/50_virtual_button_host.py off
# If Off succeeds, restore BCM ignition to Run with the PHYSICAL button;
# the Off→Run waveform has not been captured and the virtual `on` command is not validated.
python3 work/ign-relay/50_virtual_button_host.py status
python3 work/ign-relay/50_virtual_button_host.py release
```

The verifier passed both CRC-16s, CRC-32, sum8, exact owner/build hook guards, rebuilt-image
55-instruction disassembly, zero unexpected bytes across the 2,618-byte OEM diff, scratch-reference
checks and the exact `3/18/3` waveform model.

### Upstream source resolved

Read-only tracing after the failed V3 established that the visible `0x40003BAC` value is DID `418A`,
**Key Position Signal Quality Factor**, not a button level. Its source chain is:

```text
raw contact histories 0x40004310 / 0x40004314
  -> debounced contact bits 0x40003D73.b7 / b6
  -> native QF 0x40002E53: 3 when contacts agree, 2 while they disagree
  -> source struct 0x4000978B (unless IOC override 0x40003C4A != 0xFF)
  -> FUN_000B1C5C/B1CC6
  -> published QF 0x40003BAC / DID 418A
```

The inherited `r31` base in `FUN_000B1C5C` is proven as `0x40009788` by
`0xB1018 e_lis r31,0x4001; 0xB101C e_add16i r31,r31,-0x6878`. Its `+3` source has native writers
from `0x40002E53` at `0xAF82E` and `0xB04FA`; `0xAF86A`/`0xB052E` apply the IOC override only when
`0x40003C4A != 0xFF`.

The QF producer sets `0x40002E53=3` when `0x40003D73.b7 == b6` and `=2` while they disagree. Each
contact is independently debounced through a three-sample shift history. This explains both short
`3→2→3` intervals during a single physical action: one while the contacts close and another while
they open. It also proves why replaying the QF waveform could never actuate ignition.

The read-only captures closed that gate. The contact capture (`key_contacts_20260918T145008.json`)
showed a stable physical press, not a quality-factor command:

```text
+0.047 s  contacts=00  qf=3  phase=3  ign=6
+0.899 s  contacts=00  histories=0/1
+0.948 s  contacts=11  histories=7/7  qf=3
+1.098 s  contacts=11  phase=3  ign=3
+1.149 s  contacts=11  phase=1  ign=3
+1.200 s  contacts=10  qf=2                 # release mismatch
+1.248 s  contacts=00  histories=0/0  qf=3
+4.148 s  contacts=00  phase=1  ign=2
```

The 49.9 ms host cadence may have missed the corresponding close mismatch, but that does not affect
the causal result: both debounced contacts were stably high for about 250 ms before release, and
ignition changed `6→3` while they were still high. The slower vector capture
(`key_vector_20260918T145034.json`) independently recorded `0x4000978A` changing `3→1`, the
`0x40009774` transaction snapshot following `06 03 01 06 → 03 01 00 03 → 02 01 00 02`, and the
published phase/ignition changes. Its 220 ms cadence is sufficient only for stable vector fields,
not contact-edge timing.

Further static tracing resolved the causal producer boundary:

```text
0x40007A06 bits 14/13
  -> FUN_0004098C return value
  -> histories 0x40004310 / 0x40004314
  -> debounced 0x40003D73.b7 / b6
  -> native key-position state machine
```

`FUN_00040518` writes the raw halfword at `0x4051C` with
`e_sth r7,0x7A06(r6)`. The value is assembled at `0x40508..0x40516`; bits 14 and 13 are the exact
inputs later shifted into the two independent debounce histories. This is upstream of the complete
native transaction and is therefore categorically different from V2/V3's downstream QF-pointer
substitution.

### V4 — bounded raw-contact injection

V4 retains only the two vehicle-proven output holds and adds a hook at `0x40518`. With the magic
armed, both output-hold and raw-contact hooks observed, and `mode=1`, it ORs only `0x6000` into the
OEM raw input word for exactly 60 producer executions. It then restores unmodified OEM input and
latches expiry until an explicit `mode=0` rearm. Native firmware performs both three-sample
debounces, quality generation, state-machine transition and release handling.

Safety properties:

- firmware refuses injection unless the proven latch/output-hold hook has reported ready;
- mode zero and wrong magic are strict OEM pass-through paths;
- all 65,536 raw words were exhaustively checked to preserve every bit outside `0x6000`;
- expiry is one-shot and requires mode zero before re-entry;
- the host refuses to start while either real contact is asserted;
- the host always returns mode to zero, but leaves all physical-output holds armed;
- normal release is refused while BCM ignition is Off; `--force` is emergency-only.

Artifacts:

- VBF: `work/ign-relay/JV6T-14C094-AD_ignoff-hold-v4.VBF`
- SHA-256: `dee6487136d45131c23d92c24d4f3b19626ad498921cf8181bd3cedac14202aa`
- Hook: `0x40518`, OEM `70 C8 E0 00`, cave `0x11C180..0x11C23C`
- Raw source: `0x40007A06`, mask `0x6000`, bounded length 60 producer executions
- Build: `65_build_raw_contact_v4_cave.py`, `66_build_raw_contact_v4_vbf.py`
- Verify: `67_verify_raw_contact_v4.py` → **ALL CHECKS PASSED**
- Host: `68_raw_contact_v4_host.py`

The verifier passed both block CRC-16 values, file CRC-32, internal sum8 (`0x9733`), exact
owner/build hook guards, rebuilt 52-instruction VLE disassembly, displaced-instruction replay, zero
unexpected bytes across the 2,604-byte OEM diff, scratch-reference checks, the exhaustive contact
mask model, and all output-hold regressions. V4 is statically verified and vehicle-proven.

The first vehicle run succeeded exactly through the native path:

```text
native ignition transition:
  mode=1 contact_seen=1 expired=0 ticks=23 raw=0x6000
  b7/b6=1/1 hist=00000007/00000007 qf=3 phase=1 ign=3
  latch_state=0 cache=1,1

contact pulse released; output holds remain:
  mode=0 expired=0 ticks=0 raw=0x0000
  b7/b6=0/0 hist=00000000/00000000 qf=3 phase=1 ign=3
  latch_state=0 cache=1,1
```

This validates the complete evidence chain: forcing only raw bits 14/13 produced both native
debounced contacts, the native phase transition `3→1`, and ignition `6→3`; returning to mode zero
cleanly released and rearmed both debounce paths while the ignition, PCM Power and fuel-pump holds
remained active. The `ticks=23` transition also shows ignition reacted well before the bounded
60-execution guard expired.

Vehicle procedure:

```bash
python3 work/ign-relay/68_raw_contact_v4_host.py hold
# PHYSICALLY verify ignition output, PCM Power and fuel-pump output remain energized.
python3 work/ign-relay/68_raw_contact_v4_host.py off
# Confirm BCM ignition reaches Off while the engine and all held outputs remain energized.
# Restore BCM ignition to Run with the PHYSICAL Start/Stop button.
python3 work/ign-relay/68_raw_contact_v4_host.py status
python3 work/ign-relay/68_raw_contact_v4_host.py release
```

## V2 replacement — virtual Start/Stop-button pulse

The live status sample made the V1 failure conclusive:

```text
arm=A55A3CC3 mode=1 seen=1 expired=0 ticks=0 ign=6
```

`ticks=0` proves the `0x6A69A` cave was never reached by the running branch; this was not a later
writer undoing a successful store. Static tracing then resolved the supervisor's inherited `r28`
to **`0x40003BAC`**, the decoded Start/Stop-button value. The pointer is constructed on every
running supervisor dispatch at `0x6A782/0x6A78A`, before the branch fan that contains all ignition
writers.

V2 replaces only the disproven ignition hook. It keeps the vehicle-proven latch and PCM-Power holds,
but hooks `0x6A78A` and substitutes a scratch pointer containing decoded value `2` for exactly
20 supervisor invocations. **Vehicle result: this substitution was also a clean negative.** The
button hook executed (`button_seen=1`), completed and expired (`expired=1`, `ticks=0`), but ignition
remained `6`. The simultaneously observed native value was `0x40003BAC=3`, so forcing `2` merely
moved within the supervisor's shared `{2,3}` class and did not reproduce the physical-button event.
Do not interpret V2 as a working software-Off command.

- VBF: `work/ign-relay/JV6T-14C094-AD_ignoff-hold-v2.VBF`
- SHA-256: `b4b6c5b626af0d9c9203dde1f8d7d9121df00ecf9b9dbc8d79ed3f9bda1aee90`
- Hook: `0x6A78A`, OEM `1F 9C 3B AC`, cave `0x11C180..0x11C231`
- Native button cell: `0x40003BAC`; substituted shadow: `0x4001110B`
- Build: `47_build_virtual_button_cave.py`, `48_build_virtual_button_vbf.py`
- Verify: `49_verify_virtual_button.py` → **ALL CHECKS PASSED**
- Host: `50_virtual_button_host.py`

V2 verification passed both block CRC-16 values, file CRC-32, internal sum8 (`0x9FAC`), owner/build
hook guards, exact rebuilt-image disassembly (49 instructions), zero unexpected OEM-diff bytes,
zero stock references to `0x40011100..0x4001110B`, and the bounded 20-tick one-shot model.

Vehicle test order:

```bash
python3 work/ign-relay/50_virtual_button_host.py status
python3 work/ign-relay/50_virtual_button_host.py hold
# Physically confirm ignition, PCM Power and fuel-pump outputs are held.
python3 work/ign-relay/50_virtual_button_host.py off
# Ignition should now remain Off; output holds remain armed.
python3 work/ign-relay/50_virtual_button_host.py on
# Require ign>=6 before releasing the proven physical holds.
python3 work/ign-relay/50_virtual_button_host.py release
```

`off` and `on` are the same bounded virtual button pulse with opposite expected resulting states.
The host refuses `release` while ignition remains below Run unless `--force` is explicitly supplied.

## Artifact — V1 retained as evidence

- VBF: `work/ign-relay/JV6T-14C094-AD_ignoff-hold-bench.VBF`
- SHA-256: `5c270b0bec1e735752a67deb9c08a490b1ac2276eaac2b22e19f40c3d877329b`
- Build: `python3 work/ign-relay/41_build_hold_outputs_caves.py` then
  `python3 work/ign-relay/42_build_hold_outputs_vbf.py`
- Verify: `python3 work/ign-relay/43_verify_hold_outputs.py` → **ALL CHECKS PASSED**
- Trigger/monitor: `work/ign-relay/44_hold_outputs_host.py`

The verifier passed both VBF block CRC-16 values, file CRC-32, internal sum8 (`0xBDD4`), exact
rebuilt-image VLE disassembly, all hook destinations/displaced instructions, owner/build byte
agreement at all hooks, a 2,550-byte OEM diff with zero unexpected bytes, exhaustive 256-value
latch-mask simulation, the 500-tick expiry boundary, and all nine model/host unit tests.

## 1. Question this test answers

Can the BCM commit its normal internal ignition state to **Off** while these three physical outputs
remain energized independently of that state?

1. **Ignition output** — MC14013B channel whose D input is PG11/pad107 and whose shared positive-edge
   clock is PC2/pad34.
2. **PCM Power/wakeup output** — PH12/pad124/pin141, driven through `FUN_00042F50`.
3. **Fuel-pump output** — the sibling MC14013B channel whose D input is PC3/pad35 and whose shared
   clock is PC2/pad34.

The test must not use the Start/Stop button to request Off.  It forces the BCM's final per-tick
`ign_code_status` commit in software, so the physical button and its separate PCM crank-detect
contact are not part of the stimulus.

The acceptance condition is deliberately physical: `ign_code_status == 1` and the BCM's derived
ignition broadcasts show Off, while voltage remains present on all three named outputs.  Whether the
engine continues running and how `PwPck` responds are observations, not assumptions.

## 2. Proven mechanisms reused

| function | established mechanism | evidence |
|---|---|---|
| Internal ignition state | `0x6A69A` commits one `r5` path to `0x40002E3F/0x40002E41`, but it is only one of roughly twenty writers in the supervisor web and does not control the running path | **vehicle-disproven as a command hook**; see `run_to_rs/ign_supervisor.md` |
| PCM Power | Wrapper tail at `0x42F54` passes the requested PH12/pad124 level in `r4` to the GPIO HAL; forcing `r4=1` holds the output high | bench-proven 12 V / 0 V test |
| Ignition + fuel outputs | `APP_ign_fuel_latch_service @0x45274` reads `0x40003D0F`, takes b2 to PG11 and b6 to PC3, then pulses PC2 high and low | four-way bench test: `00`, `10`, `01`, `11` independently identified both outputs |

The MC14013B outputs are latched. Merely holding PG11/PC3 levels is insufficient; both data bits must
be presented before a PC2 rising edge. Conversely, a one-shot direct clock is not sufficient for the
hold, because the OEM service could later clock an Off request. The test therefore overrides the
**input seen by the OEM latch service**, letting the native service perform and own the complete
D/clock transaction.

## 3. Control interface and sequencing

Use the proven startup-zeroed, firmware-unused SRAM run beginning at `0x40011000`:

| address | width | name | meaning |
|---:|---:|---|---|
| `0x40011100` | 4 | `TEST_ARM` | must equal `0xA55A3CC3`; every other value is OEM pass-through |
| `0x40011104` | 1 | `TEST_MODE_REQ` | host-owned request: `0` = hold outputs only; `1` = hold outputs and force BCM ignition Off |
| `0x40011105` | 1 | `LATCH_HOOK_SEEN` | firmware-owned; proves the latch override ran after arming |
| `0x40011106` | 1 | `OFF_EXPIRED` | firmware-owned timeout latch; prevents immediate re-entry until the host requests mode `0` |
| `0x40011107` | 1 | reserved | must remain zero in v1 |
| `0x40011108` | 2 | `OFF_TICKS` | firmware-owned bounded-Off counter maintained only by the ignition-commit hook |

`0x40011100..0x40011109` lies inside the proven clean run
`0x40011000..0x400123C0`, which is startup-zeroed and has no firmware references or raw pointer
coincidences. The build must nevertheless repeat the reference and cave guards.

### Required order

```text
OEM
  |
  | write MODE_REQ=0, then TEST_ARM=magic
  v
HOLD_ONLY
  | output override is active immediately
  | wait LATCH_HOOK_SEEN=1
  | require latch cache b2=1, b6=1, service state=0
  | physically confirm all three outputs are energized
  |
  | write MODE_REQ=1
  v
HOLD_AND_OFF
  | final ign-code commit is forced to 1
  | all three output holds remain active
  | bounded timer sets OFF_EXPIRED=1; request remains 1 but forcing stops
  v
HOLD_ONLY (effective)
  | write MODE_REQ=0 to clear expiry/re-arm
  | verify real ign code has returned to Run while the physical button is still On
  | write TEST_ARM=0 only after that recovery
  v
OEM
```

This is make-before-break in both directions. Arming output holds is separate from forcing Off;
disarming Off is separate from releasing the holds.

## 4. Hook A — shape the native ignition/fuel latch transaction

**Site:** `0x452A8`

```text
OEM bytes: 30 E7 3D 0F
OEM insn : e_lbz r7,0x3D0F(r7)       ; read latch request byte
return   : 0x452AC
```

Cave behavior:

```c
r7 = *(uint8_t *)0x40003D0F;          // replay displaced instruction
if (TEST_ARM == MAGIC) {
    r7 |= 0x44;                       // b2 ignition=1, b6 fuel=1 only
    LATCH_HOOK_SEEN = 1;
} else {
    LATCH_HOOK_SEEN = 0;
}
return 0x452AC;
```

Why this point is preferred over the earlier direct-GPDO bench sequencer:

- it changes only the two proven request bits;
- the OEM debounce/cache logic still decides when an update is needed;
- the OEM code writes PG11 and PC3 before raising PC2, then lowers PC2 on the next service call;
- every later native transaction while armed also sees `11`, so OEM code cannot clock the outputs
  Off behind the test cave;
- no direct peripheral write races the OEM service.

The host must wait for all of:

- `LATCH_HOOK_SEEN == 1`;
- cached ignition data `0x400043F5 == 1`;
- cached fuel data `0x400043F6 == 1`;
- latch service state `0x400043F4 == 0` (clock returned low);
- physical voltage present on both outputs.

If the cache was already `11` because the engine was running, the service need not issue a fresh
clock. That is valid only after the physical voltage baseline confirms both external latches are
already On.

## 5. Hook B — hold PCM Power high

**Site:** `0x42F54`

```text
OEM bytes: 79 FF 85 7E
OEM insn : e_b 0x0003B4D2            ; tail-call GPIO write HAL
```

When `TEST_ARM == MAGIC`, force `r4=1`, then replay the displaced tail branch to the HAL. Otherwise
pass the OEM `r4` unchanged. This is the already bench-proven pin-141 interception, changed only to
use the shared 32-bit arm word.

This hook is effective synchronously: any OEM attempt to drive PH12 low while armed reaches the
wrapper and is converted to high.

## 6. Hook C — force the final BCM ignition commit Off

**Site:** `0x6A69A`

```text
OEM bytes: 70 68 E0 00
OEM insn : e_lis r3,0x4000
return   : 0x6A69E
```

Only force Off when all three gates hold:

```c
if (TEST_MODE_REQ == 0) {
    OFF_TICKS = 0;
    OFF_EXPIRED = 0;                   // explicit host re-arm step
}
if (TEST_ARM == MAGIC && TEST_MODE_REQ == 1 &&
    LATCH_HOOK_SEEN == 1 && OFF_EXPIRED == 0) {
    if (++OFF_TICKS <= OFF_TICK_LIMIT) {
        r5 = 1;                        // genuine RS/Off-side ign code
    } else {
        OFF_EXPIRED = 1;               // stop forcing; do not alter host request
        OFF_TICKS = 0;
    }
}
// Otherwise preserve the OEM-computed r5.
replay e_lis r3,0x4000;
return 0x6A69E;
```

The stock instructions at `0x6A6A2` and `0x6A6A4` then commit `r5` to
`ign_code_status` (`0x40002E3F`) and its mirror (`0x40002E41`). `ign_code=1` maps to transmitted
`Ignition_Status=Off`; no separate CAN rewrite is required.

### Bounded-Off failsafe

The first test build must not permit an indefinite forced-Off state. After a compile-time limit of
ignition-supervisor invocations, Hook C must set `OFF_EXPIRED=1` and pass the real `r5`. It must not
rewrite the host-owned `TEST_MODE_REQ`; a new Off interval is refused until the host explicitly writes
`TEST_MODE_REQ=0`, which clears the expiry latch and counter. The initial limit should target
approximately five seconds (nominally 500 × 10 ms), but the actual hook cadence must be measured from
`0x17E`/peek timestamps before calling that duration exact.

The timeout therefore makes the effective state **HOLD_ONLY**, not directly OEM, even though the
host request still reads `1`. Releasing all three physical holds in the same tick as restoring
ignition state would violate make-before-break. The operator writes `TEST_MODE_REQ=0`, verifies the
real ignition code returned to Run, and only then clears `TEST_ARM`.

A BCM reset/power cycle also clears this scratch range through the proven startup zero/ECC init, so
all hooks return to pass-through.

## 7. Proposed code-cave allocation

The stock merged image was checked: `0x11C000..0x11C2FF` is entirely `0xFF` and lies inside the
application/internal-checksum range. Suggested non-overlapping allocations are:

| cave | proposed base | purpose |
|---|---:|---|
| A | `0x11C000` | latch-service input override + seen flag |
| B | `0x11C100` | PH12/pad124 hold |
| C | `0x11C180` | final ignition commit + bounded counter |

These are reservations, not permission to write blindly. The assembler must assert each complete
span is still `0xFF`, round-trip every VLE instruction, and reject overlap based on generated blob
lengths.

## 8. Bench/vehicle procedure

All commands below are run from the repository root with `. .venv/bin/activate` already applied.
The host tool runs the peek known-truth, out-of-range and self-referential controls before acting.

```bash
python3 work/ign-relay/44_hold_outputs_host.py status
python3 work/ign-relay/44_hold_outputs_host.py hold
# Physically verify all three outputs before continuing.
python3 work/ign-relay/44_hold_outputs_host.py off
# `off` monitors the bounded interval, then requests mode 0 and leaves output holds armed.
python3 work/ign-relay/44_hold_outputs_host.py release
```

Recovery commands:

```bash
# Stop forcing Off but deliberately retain all physical-output holds:
python3 work/ign-relay/44_hold_outputs_host.py recover

# Restore Run first and then release all holds:
python3 work/ign-relay/44_hold_outputs_host.py release

# Only if normal Run cannot recover and immediate output release is intentionally required:
python3 work/ign-relay/44_hold_outputs_host.py release --force
```

Conditions: vehicle stationary, transmission in P, parking brake applied, ventilated/open-air test
area, voltmeters connected before arming, UDS disarm command ready.

1. **OEM baseline / positive controls**
   - Start normally; do not press Start/Stop again during the experiment.
   - Read `0x40002E3F` and require Run (`6/7`; normally `7`).
   - Measure ignition output, PH12 PCM Power and fuel-pump output; require all three energized.
   - Capture HS CAN including `0x17E`, `0x0C8`, `0x150`, `0x280`, `0x090`.
2. **Arm HOLD_ONLY**
   - Write `TEST_MODE_REQ=0`, then write the 32-bit magic to `TEST_ARM` last.
   - Wait for `LATCH_HOOK_SEEN=1`, latch caches `1/1`, and service state `0`.
   - Re-measure all three outputs. Ignition state must remain Run.
3. **Force BCM Off without the button**
   - Write `TEST_MODE_REQ=1` only.
   - Require `0x40002E3F==1` and `0x17E Ignition_Status=Off`.
   - Measure all three outputs continuously; each must remain energized.
   - Record `PwPck`, RPM, PCM frame presence, cluster behavior and any DTCs. Do not infer them.
4. **Automatic recovery control**
   - Do nothing and verify `OFF_EXPIRED` becomes `1`, forcing ceases, and the real ignition code
     returns to Run while `TEST_ARM` still holds all three outputs.
   - Write `TEST_MODE_REQ=0`; verify `OFF_EXPIRED==0` and `OFF_TICKS==0`.
5. **Release in reverse order**
   - After Run is restored, write `TEST_ARM=0`.
   - Confirm normal driving state remains unchanged.
6. **OEM shutdown negative control**
   - Now press Start/Stop normally.
   - Confirm the BCM reaches Off and all three outputs eventually de-energize through stock logic.
   - This proves the test did not leave either MC14013B channel latched or PH12 permanently forced.

Immediate manual recovery before timeout: set `TEST_MODE_REQ=0`; after `ign_code` is back at Run,
set `TEST_ARM=0`. If UDS becomes unavailable, wait for `OFF_EXPIRED` to stop the forced-Off interval;
reset/power-cycle is the final default-off recovery.

## 9. Build and verification requirements

The builder must start from the stock `JV6T-14C094-AD.VBF` whose expected hash is checked, and must:

1. include the proven peek/poke service for control and readback;
2. guard all three hook sites with the exact OEM bytes above;
3. guard all generated cave spans as stock `0xFF`;
4. assemble VLE only through Ghidra with `contextreg=0x20000000`;
5. re-disassemble the rebuilt-image bytes and verify every branch target, displaced instruction and
   return/tail-call;
6. simulate the state sequence, including wrong magic, HOLD_ONLY, delayed latch-hook readiness,
   HOLD_AND_OFF, timeout to HOLD_ONLY, and reverse release;
7. prove the latch override alters only `0x44` and preserves the other six bits of `0x40003D0F`;
8. repair internal sum8, every VBF block CRC-16 and file CRC-32 in that order;
9. derive the allowed OEM-diff set from generated blob metadata and require zero unexpected bytes;
10. emit artifact SHA-256, hook/cave geometry and the exact scratch/control protocol.

The first artifact is a **test harness**, not a feature firmware. A successful result proves that the
three BCM physical outputs can be decoupled from the BCM's ignition-state machine; it does not by
itself prove a safe production handoff or remote-start takeover.
