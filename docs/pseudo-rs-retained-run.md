# Pseudo-RS retained-run firmware — `JV6T-14C094-AD`

**Status:** ✅ core behavior proven on the vehicle with the diagnostic-equivalent mode-hold build.

**Clean final artifact:**
`work/run-takeover-pseudo-rs-final/JV6T-14C094-AD_takeover-pseudo-rs-final.VBF`

| Item | Value |
|---|---|
| Target application | `JV6T-14C094-AD` |
| OEM input VBF SHA-256 | `1569cde589ec546f801457580ccf6a063f1dc8d832bde020357a522014a13d7d` |
| Clean final VBF SHA-256 | `9faab519b6a90c4fdc051c811a453a31639b85f11236f71fd3917af9dcc24887` |
| Vehicle-proven diagnostic-equivalent SHA-256 | `0c213a8765aca2ef4cc0371b6b2b20d860cbc0291a9b18db83f5525f879f20e7` |
| ECU address | `0x726` |
| Final internal sum8 | `0xF1CF` |
| Final application CRC-16 | `0xE9EE` |
| Final RCHW CRC-16 | `0x52E7` |
| Final file CRC-32 | `0xB07A3936` |

The clean final image differs from the vehicle-proven build only by removing the temporary MS-CAN
`0x295 d4:d5` diagnostic stream and repairing integrity. The retained-run, pseudo-RS, SCL mode-hold,
entry, exit and handover code is unchanged.

### Separate ACC-FIX combination

The clean final artifact above does **not** contain ACC-FIX. Its two TX caves have no ACC-FIX
manifest, no reads of `0x40000707`/`0x40000705`, and no edge latch at `0x40011000`.

A separately named combined build is available without altering the clean artifact:

```text
work/run-takeover-pseudo-rs-acc-fix/JV6T-14C094-AD_pseudo-rs-plus-acc-fix.VBF
SHA-256: 7815a591aa97b767e301ee14e93f2c938c320a71139d623b5e946eea9dcb9a29
```

That variant inserts the established ACC-FIX `0x030` remap into both existing TX hook caves. Its
pseudo-RS code differs from the clean build only in those shared caves and the repaired internal
checksum. It passed 21 pseudo-RS model tests, 9 ACC-FIX model tests, 178 firmware checks, integrity
validation and Ghidra VLE round trips. The newly combined binary remains separately named because it
has not yet been recorded as vehicle-tested as a combination. See
[`../work/run-takeover-pseudo-rs-acc-fix/README.md`](../work/run-takeover-pseudo-rs-acc-fix/README.md)
and [`acc-fix.md`](acc-fix.md).

This document is specific to `JV6T-14C094-AD`. Every address, instruction, cave, mailbox and RAM cell
is version-specific and must be re-derived before porting.

---

## 1. Purpose and externally visible behavior

The firmware adds a retained-run mode for a key-started engine. Its intended sequence is:

```text
engine running normally with physical key
→ key is taken outside
→ physical remote LOCK is pressed
→ BCM retains the physical ignition/fuel and PCM-power outputs
→ BCM internal ignition is allowed to become Off
→ driver-door input is synthesized open then closed through the native input path
→ native internal RFA LOCK and release events are synthesized
→ doors lock through OEM BCM logic
→ selected outgoing MS-CAN fields present a minimal remote-start-like state
→ engine and required physical outputs remain held indefinitely
→ user may unlock and open the driver door
→ passive key authentication plus one START press hands over to ordinary ignition Run
→ pseudo mode and all holds release without stopping the engine
```

An alternative exit remains available:

```text
physical Remote Start command while pseudo mode is active
→ pseudo mode clears
→ retained outputs release
→ engine stops
→ BCM remains ignition Off
```

There is no pseudo-mode runtime limit. Door unlock and driver-door opening do not terminate retained
run.

---

## 2. Design boundary: this is not native remote-start ownership

The implementation does **not** claim a genuine BCM remote-start session. Earlier experiments tried
to hand a key-running engine into the native RS state machine, but the native session latch did not
establish reliably. That architecture was abandoned.

The final design deliberately separates four responsibilities:

1. **Retain physical outputs** needed to keep the already-running engine alive.
2. **Let BCM internal ignition become Off**, so normal passive-key/start-button processing can later
   perform a real handover.
3. **Present a minimal pseudo-RS state on MS-CAN** for body/HVAC behavior.
4. **Keep the SCL supervisor on its ordinary running/unlocked path**, without creating a native RS
   session or fabricating PATS/LIN traffic.

The engine is never started by the pseudo sequence. It must already be running under the physical key
when the trigger is accepted.

---

## 3. Trigger conditions and fail-closed arming

A physical LOCK rising edge can arm retained run only when all of these are true:

| Predicate | Required value |
|---|---|
| Authenticated physical RFA command | LOCK asserted |
| Passive-key location | key outside |
| Engine | running |
| Internal BCM ignition | `>= 6` |
| Internal `PwPck` | exactly `5` |
| Trigger fob | dynamic authenticated `PKeyId` captured from the real request |

The LOCK edge is latched so a held button cannot arm twice. Releasing the button clears the edge
latch.

After initial arming, phase 1 performs a pre-hold confirmation. Both independent output hooks must run
and report that their outputs were held on 20 consecutive controller confirmations. The controller
also rejects arming if a real ignition contact is already active. Any failed prerequisite clears the
magic word and releases the partial hold.

Only after this confirmation does the firmware enter phase 2 and allow BCM ignition to transition
Off.

---

## 4. State machine

State lives in zero/ECC-initialized SRAM starting at `0x40011200`. The magic word `0x484F4C44`
(`"HOLD"`) is written last when arming and cleared first on release; all hooks require it before
changing OEM behavior.

| Phase | Value | Meaning | Main transition |
|---|---:|---|---|
| inactive | `0` | OEM behavior | accepted physical LOCK → `1` |
| PREHOLD | `1` | hold outputs and validate both hooks | 20 valid confirmations → `2` |
| CONTACT | `2` | generate bounded dual-contact pulse; start SCL-local mode hold | 60 controller ticks → `4` |
| unused | `3` | intentionally unused | — |
| DOOR_OPEN | `4` | invert sampled PD13 driver-door bit | four complete OEM `0x080` periods → `5` |
| DOOR_CLOSE | `5` | restore genuine PD13 sample | five complete OEM `0x080` periods → `6` |
| RFA_LOCK | `6` | publish deterministic native internal RFA LOCK | committed command `0x41` → `7` |
| RFA_RELEASE | `7` | publish deterministic release | committed `0x41` observed, inject `0` → `8` |
| RFA_RELEASE_WAIT | `8` | wait for committed command to return to zero | command `0` → `9` |
| PSEUDO_DARK | `9` | initial dark pseudo presentation | five `0x080` periods → `10` |
| PSEUDO_HOLD | `10` | steady retained-run presentation | RS exit or genuine ignition Run |

The RFA commit waits are bounded by 200 RX-unpack entries. A timeout clears the magic and output hold
rather than leaving a half-completed state.

### 4.1 Scratch layout

The active layout is:

| Address | Offset | Use |
|---|---:|---|
| `0x40011200` | `+0x00` | magic `0x484F4C44`; zero means inactive |
| `0x40011204` | `+0x04` | output-hold/armed byte |
| `0x40011205` | `+0x05` | physical LOCK press-edge latch |
| `0x40011207` | `+0x07` | phase |
| `0x4001120E` | `+0x0E` | ignition/fuel-latch hook observed flag |
| `0x4001120F` | `+0x0F` | PCM-power hook observed flag |
| `0x40011210` | `+0x10` | pre-hold confirmation counter |
| `0x40011212` | `+0x12` | contact-duration counter |
| `0x40011214` | `+0x14` | door/RFA/pseudo phase counter |
| `0x40011218` | `+0x18` | authenticated trigger `PKeyId` |
| `0x4001121A` | `+0x1A` | pseudo-RS exit inhibit for lockless native-RS remap |

Other bytes in the declared `0x40011200..0x4001121B` region are cleared/reserved by the controller.
Temporary diagnostic builds used `+0x1B`; the clean final firmware does not use it and does not alter
`0x295`.

---

## 5. Step-by-step operation

### 5.1 Physical LOCK arms the controller

The generic periodic TX-walker hook sees the OEM MS-CAN/RFA state while the real authenticated LOCK
is being processed. It captures the current `PKeyId`, validates key-outside, engine-running,
ignition and `PwPck`, clears the scratch region, sets hold/phase fields and finally writes the magic.

No fixed fob ID is used. Vehicle captures showed that the authenticated ID is dynamic.

### 5.2 Physical engine outputs are retained

Two independent OEM output paths are hooked:

- At `0x452A8`, the OEM ignition/fuel latch value is loaded and ORed with `0x44` while hold is active.
- At `0x42F54`, the PCM-power HAL argument is forced to `r4 = 1` while hold is active.

Each hook sets its own observed flag. Phase 1 advances only if both hooks continue to execute. This
prevents BCM ignition from being changed until both physical paths have demonstrably entered the
retained state.

The holds have no normal timeout in steady pseudo mode. They end only through an explicit exit or a
fail-closed setup timeout.

### 5.3 Shutdown command is narrowly suppressed

Once phase 2 begins, both generic HS-CAN TX paths inspect only the mailbox carrying `0x150`
(`CS = 0xFFFC00A0`). If payload byte d2 has low-three-bit command `6`, only that low field is changed
to `0`; upper packed bits are preserved:

```c
if (pseudo_phase >= 2 && (d2 & 0x07) == 6)
    d2 &= 0xF8;
```

No other value and no other mailbox is modified. This prevents the key-removal transition from
sending the shutdown command that would defeat retained run.

### 5.4 A bounded synthetic ignition-contact pulse lets BCM ignition go Off

The controller rechecks the trigger predicates and confirms that neither raw nor debounced physical
contact input is active. It then ORs `0x6000` into the controller's contact word for exactly 60
controller invocations.

The synthetic contact is deliberately bounded. A real raw-contact assertion or key-location failure
clears the operation. The debounced contact image is not used as a cancellation condition during the
pulse because it reflects the synthetic input itself.

At the same phase boundary, the SCL-local mode hold begins (section 8), before BCM ignition is allowed
to leave Run.

### 5.5 Driver door is synthesized through PD13

After the contact pulse, the input hook at `0x50736` changes only the sampled driver-door bit:

```c
if (phase == DOOR_OPEN)
    sampled_switch_byte ^= 0x20;
```

It does not rewrite an outgoing door frame. The modified sample flows through normal BCM input
debounce, body logic, courtesy/audio logic and frame composition.

The open interval is counted by four complete natural `0x080` periods. The bit is then restored and
five complete periods are allowed for the native close processing. `0x080` is used only as a stable
clock during this sequence; its payload is not used as a door-state oracle.

### 5.6 Native internal RFA LOCK and release are published

After the door close interval, the RX-unpack hook publishes one deterministic internal RFA LOCK
command and then a deterministic release:

```text
command 0x41 → wait until APP_rke_command_code == 0x41
command 0x00 → wait until APP_rke_command_code == 0x00
```

The internal RFA image fields are assigned, not ORed into stale data:

- command-valid/source bits are replaced with the known native form;
- d3 event bit is asserted;
- d4 receives the captured physical trigger's `PKeyId`;
- d6 low six bits are replaced with `0x20` while preserving high bits;
- d7 receives exactly `0x41` or `0x00`.

All required outer and inner event flags are asserted so the normal application signal-processing
chain consumes the synthetic event. The outgoing door/lock frame `0x03A` remains completely OEM.

### 5.7 Pseudo-RS presentation enters DARK then HOLD

After the committed RFA command returns to zero, phase 9 starts. It lasts for five natural `0x080`
periods and then becomes steady phase 10.

The output edits are intentionally small and mailbox-gated.

#### Full-byte substitutions

| Frame | Mailbox CS | DARK | HOLD |
|---|---|---|---|
| MS `0x080` | `0xFFFC40D0` | d1=`03`, d2=`01`, d3=`3E`, d4=`D9`, d5=`01`, d7=`02` | d1=`83`, d2=`00`, d3=`3F`, d4=`D9`, d5=`00`, d7=`02` |
| MS `0x3A0` | `0xFFFC42C0` | d0=`11` | d0=`11` |

Bytes not listed remain live OEM values.

#### Masked substitutions

| Frame | Mailbox CS | Edit |
|---|---|---|
| MS `0x415` | `0xFFFC4300` | `d6 = (OEM_d6 & 0x0F) | 0x80` |
| MS `0x1E0` | `0xFFFC4150` | `d2 = OEM_d2 & 0xC3` |

The `0x415` edit presents `PwPck=8` to other modules while preserving unrelated packed low-nibble
signals. The `0x1E0` edit clears only mask `0x3C` (`RheostatPositionCmd`) so pseudo mode does not
request interior brightness.

Frames `0x03A`, `0x295`, `0x2A0` and all unlisted frames remain OEM/live. The physical interior-light
relay is not hooked; OEM bytes at `0x41414` remain `31 1E 3D 14`.

### 5.8 Internal `PwPck` is made coherent

Editing outgoing `0x415` cannot change BCM's own internal state. A separate commit-boundary hook at
`0x49842` performs only this substitution after phase 9 begins:

```c
if (received_PwPck == 5)
    committed_PwPck = 8;
else
    committed_PwPck = received_PwPck;
```

The PCM's original HS-CAN traffic is not rewritten. Values other than `5` pass through unchanged.

### 5.9 User unlocks and enters

Door unlock and driver-door opening are deliberately not pseudo exit conditions. OEM RFA/DDM/body
logic continues to unlock the doors and report door state while the engine outputs remain held.

### 5.10 START performs genuine ignition handover

The passive key authenticates through normal PATS/RFA processing. The START request then changes BCM
internal ignition from Off to Run. As soon as internal ignition reaches `>= 6`, the pseudo controller
clears the magic and hold state without issuing an engine-stop request.

The output hooks immediately return to OEM behavior because their magic gate no longer matches. The
engine continues under ordinary key-driven ownership.

Vehicle-proven transition from `mscan_scl_mode_hold2.log`:

```text
46.854 s  passive key authenticated
46.917 s  normal SCL activity indication
46.935 s  MS 0x3A0 changes 11 → 41 (BCM ignition Run)
46.947 s  pseudo 0x080 presentation disappears
48.902 s  multiplexed diagnostic confirms internal ignition 1 → 7
```

Authentication to Run took approximately 81 ms. `SCLFailureInd` remained zero and the engine
continued running.

### 5.11 Remote Start button performs shutdown exit

A committed physical Remote Start enum `8` during phase 9 or 10 clears pseudo mode and releases the
physical holds. The engine then stops because ownership is not transferred to ordinary ignition.

`RS_EXIT_INHIBIT @ 0x4001121A` remains set until the committed command returns to zero. This prevents
the separate lockless-native-RS convenience patch from remapping the same shutdown press into a new
native RS start.

---

## 6. Steering-column-lock integration

### 6.1 Why ordinary ignition-Off logic failed

PC13 is only the SCL module's power enable. Lock/unlock direction and authentication are exchanged on
LIN with the PATS-paired SCL; the firmware does not fabricate this traffic.

Without the final SCL patch, pseudo mode created an unsupported combination:

```text
engine/PCM retained awake
+ BCM internal ignition Off
+ native-RS SCL handoff absent
```

The SCL supervisor left running mode 7, progressed through modes 8 and 5, asserted a secondary safety
condition and published `SCLFailureInd=4` approximately 6.1 seconds after ignition Off. Passive key
authentication still succeeded, but BCM rejected ignition Run.

The decisive enum-4 condition was:

```c
RAM32(0x4000980C).bit17 &&
(RAM16(0x400097C8) >= 10 || RAM16(0x40002D32) >= 100)
```

In the failed captures, threshold A was already above 10; entering mode 5 asserted bit17.

### 6.2 Why fault suppression was rejected

`SCLFailureInd @ 0x40002EB4` is a published status, not the root ignition gate. Clearing it would hide
a real SCL fault while leaving the SCL/PATS state machine inconsistent. PC13 forcing and fabricated
LIN commands were rejected for the same reason.

### 6.3 Final SCL-local mode hold

Native remote start sets global `0x40003CB1.bit7` before PCM start. The SCL supervisor treats that bit
like ignition-on and retains its running/unlocked mode. Setting the global cell was rejected because
it has many consumers outside SCL.

Instead, three SCL-local reads are hooked:

| Read | OEM instruction | Cave | Return |
|---|---|---|---|
| `0x0B3262` | `e_lbz r4,0x3CB1(r4)` | `0x117B00` | `0x0B3266` |
| `0x0B34AA` | `e_lbz r4,0x3CB1(r4)` | `0x117B80` | `0x0B34AE` |
| `0x0B363C` | `e_lbz r4,0x3CB1(r4)` | `0x117C00` | `0x0B3640` |

Each cave replays the OEM load and then applies:

```c
if (magic == 0x484F4C44 && phase >= CONTACT)
    local_value |= 0x80;
```

The global `0x40003CB1` is never written. Outside active pseudo setup, the genuine loaded value passes
through unchanged.

Starting this local view at phase 2—before ignition is forced Off—is essential. A superseded build
that enabled it only at phase 9 was too late: the supervisor had already left mode 7 and entered mode
9, still producing a fault. With phase-2 activation, on-vehicle captures showed:

```text
internal ignition 7 → 3 → 1
SCL supervisor remains mode 7
bit17 remains 0
primary fault remains 0
SCLFailureInd remains 0
```

On cancellation without a START request, the SCL supervisor returned naturally from mode 7 to mode 3
after pseudo state cleared, and ignition remained Off.

---

## 7. Lockless native-RS convenience patch

The final image also retains the previously proven convenience behavior: an inactive physical RS
command can start native remote start without a prerequisite LOCK press.

At `0x0ADF5E`, committed enum `8` is compared as enum `1` only when all of these are true:

- pseudo mode is inactive;
- `RS_EXIT_INHIBIT` is clear;
- native RS session latch bit7 is clear.

The accepted transition at `0x0ADF92` changes OEM state `7` to state `2` (`48 70 → 48 20`). During an
active native session, during pseudo mode, or during a pseudo shutdown press, the command passes
through unchanged so native stop behavior remains available.

This convenience patch is independent of pseudo retained run.

---

## 8. Complete OEM modification map

Every hook is guarded by expected OEM bytes. A mismatch aborts the build.

| Component | Hook | OEM bytes | Cave | Cave bytes | Purpose |
|---|---:|---|---:|---:|---|
| periodic TX walker | `0xFC440` | `00 E7 B0 7D` | `0x117400..0x117857` | 1112 | arm/exit controller, `0x150` suppression, pseudo MS presentation |
| `PwPck` commit | `0x49842` | `34 7F 02 3A` | `0x11A000..0x11A057` | 88 | internal `5→8` substitution in pseudo phase |
| single TX packer | `0xFC2C2` | `5C EA 00 00` | `0x11A400..0x11A479` | 122 | second `0x150` suppression path |
| lockless native RS | `0xADF5E` | `A1 04 2E F0` | `0x11B000..0x11B069` | 106 | session-aware enum `8→1` compare |
| SCL view 1 | `0xB3262` | `30 84 3C B1` | `0x117B00..0x117B53` | 84 | phase-2 SCL-local `CB1.bit7` view |
| SCL view 2 | `0xB34AA` | `30 84 3C B1` | `0x117B80..0x117BD3` | 84 | same, second SCL state path |
| SCL view 3 | `0xB363C` | `30 84 3C B1` | `0x117C00..0x117C53` | 84 | same, reverse/exit path |
| ignition/fuel latch | `0x452A8` | `30 E7 3D 0F` | `0x11D000..0x11D057` | 88 | retain output mask `0x44` |
| PCM power HAL | `0x42F54` | `79 FF 85 7E` | `0x11D100..0x11D151` | 82 | retain PCM power argument `r4=1` |
| controller | `0x40518` | `70 C8 E0 00` | `0x11D200..0x11D3A1` | 418 | prehold validation and bounded contact pulse |
| RFA RX unpack | `0x48C6E` | `18 21 06 D0` | `0x11D400..0x11D611` | 530 | deterministic internal LOCK/release publication |
| PD13 input | `0x50736` | `73 48 E0 00` | `0x11D900..0x11D941` | 66 | native driver-door open/close input sequence |

One direct instruction edit remains:

| Address | OEM | Final | Purpose |
|---:|---|---|---|
| `0x0ADF92` | `48 70` (`se_li r0,0x7`) | `48 20` (`se_li r0,0x2`) | accepted lockless-native-RS transition |

All caves replace OEM `0xFF` fill and lie inside the application block and internal-checksum range.
The final OEM application diff contains 2915 changed bytes and zero differences outside declared
hooks, caves, direct edit and integrity fields.

---

## 9. Explicit non-changes

The final firmware does **not**:

- claim native RS ownership for pseudo retained run;
- start an engine that was not already key-running;
- force PC13 or bypass its electrical readback;
- fabricate SCL LIN or PATS authentication traffic;
- clear or suppress `SCLFailureInd`;
- write global `0x40003CB1`;
- rewrite outgoing `0x03A`;
- rewrite `0x295` or `0x2A0`;
- freeze whole `0x415` or `0x1E0` payloads;
- modify PCM-originated HS-CAN traffic;
- touch the physical interior-light relay at `0x41414`;
- terminate pseudo mode on door unlock/open;
- impose a steady-state pseudo timeout.

---

## 10. Exit and failure behavior

### Successful ignition handover

```text
internal ignition >= 6
→ clear magic/hold/phase/counters
→ release `0x150` suppression
→ release output holds
→ release SCL-local view
→ keep engine running under ordinary ignition
```

### Physical RS shutdown

```text
committed RFA enum 8 during phase >= 9
→ set RS_EXIT_INHIBIT
→ clear pseudo magic and holds
→ engine stops
→ keep lockless-RS enum remap disabled until committed RFA command returns to zero
```

### Setup failure

Any failed prerequisite, real conflicting contact, key no longer outside, RFA commit timeout or setup
hook timeout clears the magic and releases partial holds. The operation fails closed.

### Hardware fallback

A BCM reset/power cycle clears the zero-initialized scratch region and therefore clears every pseudo
hook gate.

---

## 11. Vehicle validation evidence

### Failure control before the SCL fix

Failed pseudo captures consistently showed:

```text
BCM ignition Off
+ approximately 6.1 seconds
→ SCLFailureInd = 4
→ passive key still authenticates
→ BCM refuses Run
```

PC13 request/readback matched and its mismatch accumulator remained zero. Later diagnostics proved
that PC13 was only the SCL power enable and that the fault originated in the SCL supervisory mode,
not the GPIO driver.

### Mode-hold validation without START

`mscan_scl_mode_hold1.log` ran pseudo mode well past the previous timeout:

```text
SCL mode = 7 continuously
bit17 = 0
primary fault = 0
SCLFailureInd = 0
```

After physical RS cancellation, ignition remained Off and the SCL state returned naturally.

### Successful handover validation

`mscan_scl_mode_hold2.log` proved the complete sequence:

- pseudo presentation established;
- no SCL fault during a long hold;
- passive key authenticated;
- BCM ignition changed Off→Run in 81 ms;
- pseudo presentation disappeared;
- engine continued running;
- SCL mode stayed 7 and failure remained zero.

---

## 12. Build and verification

From the repository root:

```bash
. .venv/bin/activate
python3 -O work/run-takeover-pseudo-rs-final/02_build_caves.py
python3 -O work/run-takeover-pseudo-rs-final/03_build_vbf.py
python3 work/run-takeover-pseudo-rs-final/04_verify.py
sha256sum work/run-takeover-pseudo-rs-final/JV6T-14C094-AD_takeover-pseudo-rs-final.VBF
vbflasher info work/run-takeover-pseudo-rs-final/JV6T-14C094-AD_takeover-pseudo-rs-final.VBF
```

Required final verifier result:

```text
21 behavioral tests passed
167 firmware checks passed
12 caves/hooks round-tripped as VLE
OEM application diff: 2915 bytes
unexpected OEM differences: 0
internal sum8:       0xF1CF
application CRC-16: 0xE9EE
RCHW CRC-16:        0x52E7
file CRC-32:        0xB07A3936
VBF integrity:      OK
```

The builder performs edits in the required order:

1. verify OEM source SHA-256;
2. assert original bytes at every hook, cave and direct edit;
3. install generated VLE branches and caves;
4. repair internal sum8;
5. repair each VBF block CRC-16;
6. repair VBF file CRC-32.

The verifier derives code lengths and hook destinations from `hold_blobs.json`, disassembles rebuilt
bytes under VLE context, compares every instruction stream, checks stack/register preservation,
simulates behavior and limits the OEM diff to declared spans.

---

## 13. Flash, recovery and post-flash checks

Flash the clean final application VBF:

```bash
vbflasher flash --quiet-bus --yes \
  /home/gl/Projects/ford/BCM/Research/work/run-takeover-pseudo-rs-final/JV6T-14C094-AD_takeover-pseudo-rs-final.VBF
```

Clean final SHA-256:

```text
9faab519b6a90c4fdc051c811a453a31639b85f11236f71fd3917af9dcc24887
```

Stock recovery:

```bash
vbflasher flash --quiet-bus --yes \
  /home/gl/Projects/ford/BCM/Research/JV6T-14C094-AD.VBF
```

After flashing, verify:

1. BCM boots without integrity/safe-mode DTCs.
2. Normal key start and shutdown still work.
3. Ordinary SCL lock/unlock behavior remains OEM outside pseudo mode.
4. Pseudo mode survives beyond the old 6.1-second SCL failure point.
5. Unlock and driver entry do not stop the engine.
6. One START press hands over without engine interruption.
7. Physical RS cancellation stops the engine and leaves ignition Off when no START request is pending.
8. Native remote start and its stop command remain functional.

---

## 14. Files

| File | Purpose |
|---|---|
| `work/run-takeover-pseudo-rs-final/stage2_model.py` | executable behavioral model |
| `work/run-takeover-pseudo-rs-final/test_stage2_model.py` | 21 regression tests |
| `work/run-takeover-pseudo-rs-final/02_build_caves.py` | VLE cave/hook builder and manifest generator |
| `work/run-takeover-pseudo-rs-final/03_build_vbf.py` | guarded VBF patcher and integrity repair |
| `work/run-takeover-pseudo-rs-final/04_verify.py` | structural, integrity, disassembly, behavior and diff verifier |
| `work/run-takeover-pseudo-rs-final/hold_blobs.json` | generated addresses, bytes and round-trip disassembly |
| `work/run-takeover-pseudo-rs-final/build_info.json` | hashes and repaired integrity values |
| `work/run-takeover-pseudo-rs-final/JV6T-14C094-AD_takeover-pseudo-rs-final.VBF` | clean final artifact |

Superseded diagnostic artifacts remain useful only as research evidence. They must not be confused with
the clean final SHA listed above.
