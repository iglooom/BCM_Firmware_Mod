# CTA haptic — steering-wheel vibration on a cross-traffic alert in reverse

**Status:** ✅ **owner-confirmed on the car** with the test build below, and shipped in
**`release/r2`** together with the HSW status bit (`release/r2/README.md`; r2 sha256
`f5c435b3…`). The test build stays here as the reference that r2's verifier pins.
r2 differs from it in one constant: **at most two vibrations per alert event** (cap `RUNMAX`
250 → 100 frames; the test build allowed four over 5 s).

```
VBF     : work/cta-haptic/JV6T-14C094-AD_r2test-ctahaptic.VBF   (application only)
sha256    6fabdb4472b92d28a74856a1e70bb3b65da05b2fc1617fd8c69e79c82daa60af
base    : release/r1/JV6T-14C094-AD_r1.VBF (1d17b352…) — r1 + CTA haptic, nothing else
flash   : vbflasher flash --quiet-bus --yes work/cta-haptic/JV6T-14C094-AD_r2test-ctahaptic.VBF
rollback: release/r1/JV6T-14C094-AD_r1.VBF
build   : 02_build_caves.py -> 03_build_vbf.py -> 04_verify.py (ALL PASS, 04_verify.out)
```

Regenerate every number: `python3 work/cta-haptic/01_evidence.py` (output saved in
`work/cta-haptic/01_evidence.out`).

## 1. What the menu "LDW test" actually does (proven, `*_pscm_testwarn.log`)

The capture contains three changes of the LDW **intensity** setting (Medium→Low→Medium→High). No
real lane-departure warning is involved: the IPMA's LDW warning-state field in `0x0A5` reads 7
("suppressed L+R") in all 746 frames. The car is in P at 0 km/h.

```
 t (s)   bus frame sender  intensity (1 Low, 2 Med, 3 High)
 4.998   MS  0x255  IPC     2 -> 1     IPC menu request, d7 mask 0x18
 5.000   HS  0x0C8  BCM     2 -> 1     BCM gateway, 2 ms, d4 mask 0x30
 5.017   HS  0x0A5  IPMA    2 -> 1     camera passes it to the PSCM, 17 ms
 5.12    PSCM torsion-bar torque oscillates for ~1.3 s, then stops while the value is held
```

Same chain at 7.64 s (1→2) and at 10.36 s (2→3). Per edge, the oscillation in PSCM `0x140`
torsion-bar torque (100 ms bins, peak-to-peak) is:

| `0x0A5` edge | starts after | lasts | peak p-p |
|---|---|---|---|
| →Low | 0.10 s | ~1.3 s | 0.84 Nm |
| →Medium | 0.10 s | ~1.3 s | 1.02 Nm |
| →High | 0.10 s | ~1.3 s (a slow hand-torque bump follows) | 1.36 Nm |
| null control, 5 s before the first edge | — | — | ≤ 0.06 Nm |

The PSCM plays a **one-shot preview on each change** of the intensity it receives in `0x0A5`, and
its strength is the new intensity. A held value produces nothing, so it is triggered by the edge,
not by the level. The torque channel is sampled at 50 Hz and cannot resolve the vibration
frequency; it shows the envelope (three ~0.4 s bursts).

## 2. The lever the BCM owns

- `0x0A5` belongs to the IPMA and is protected by a checksum and a rolling counter (the
  `ford_0a5.py` solver exists). A second sender on that ID collides with the camera's frames, so
  the BCM cannot carry a real "LDW warning left/right" request. **Rejected.**
- `0x0C8` is a **BCM TX frame** (CAN0 MB1). Its d4 bits 5:4 are the intensity request the IPMA
  copies into `0x0A5` (§1). Changing those two bits in the TX mailbox, using the same
  mailbox-injection method as acc-fix, makes the camera forward a change, and the PSCM plays the
  preview. **Chosen.**

The OEM TX image keeps the IPC's value. The override is applied only in the mailbox, so the
first frame after the override ends carries the user's setting again.

## 3. CTA input: the BCM's own MS `0x361` (proven)

The SOD radars report on MSX-CAN, and the BCM gateways their alerts to the IPC in MS `0x361`
(CAN1 MB33). Reading its **TX mailbox** avoids the unmapped MSX RX path (`gateway_map.md` §8.5).

| bit | meaning |
|---|---|
| d2 `0x02` | right alert |
| d4 `0x10` | left alert |
| d2 `0x25` / d4 `0xE0` | update/valid bits for the right/left fields, set in every live frame |

Period: 121 ms (median, 3 captures). Every alert episode on disk is listed below. All four with a
simultaneous HS log happened with reverse engaged (`0x080`):

| capture | side | duration | reverse |
|---|---|---|---|
| `IPC/mscan_drive.log` | R | 1.92 s | yes |
| same | R | 2.28 s | yes |
| same | R | 2.40 s | yes |
| same | R | 2.16 s | yes |
| `ABS/mscan_acc_drive_dbg3.log` | R | 2.04 s | no HS log |
| `PCM/PCM_Research/mscan_acc_10.log` | L | 2.76 s | no HS log |

The SOD modules generate cross-traffic alerts only in reverse. A separate gear gate is optional,
as a second safeguard.

## 4. Firmware (r2-test, layered on `release/r1`)

Three more gates go into the r1 chained cave pair behind the same two hooks (`0xFC2C2`
single-frame packer, `0xFC440` walker). The four r1 bodies are exec'd from the r1 builder source,
not retyped. The only sanctioned edit is in `tpms_body`: the gate miss `("BNE","DONE")` becomes
`("BNE","CTA")`, and the closing `("LBL","DONE")` becomes `("B","DONE")`.

| gate (mailbox CS) | frame | action |
|---|---|---|
| `0xFFFC4290` CAN1 MB33 | MS `0x361` | **capture:** `S_ALERT = (d2 & 0x06)==0x06 or (d4 & 0x30)==0x30`, i.e. alert bit AND its update bit; `S_AGE = 50` |
| `0xFFFC0090` CAN0 MB1 | HS `0x0C8` | **emit:** below |
| `0xFFFC4240` CAN1 MB28 | MS `0x2A7` | **echo hold:** while `S_HOLD > 0`, d7 bits 5:4 := `S_USER` |

- **Mailbox indices** are list positions in the filter lists (`0x146530` HS, `0x146950` MS;
  `gw_mbfull.py`), cross-checked against the shipped gates (`0x150` = MB2, `0x280` = MB23,
  `0x281` = MB24).
- **Payload bytes:** the TX records for MB1/MB28/MB33 have present mask `0xFF`, so the packer
  rewrites every byte from the OEM image on each send. Mailbox edits therefore never persist.
- **Why the update bit is required:** the `0x361` TX record clears the update bits after each
  send (post-TX masks d2 `0xDA`, d4 `0x1F`), while the alert bits themselves persist. A source
  that stops therefore leaves a stale alert bit, but never a stale alert bit with its update bit
  set.

**Intensity = the user's current LDW setting** (owner choice). The PSCM previews on a *change*
and at the *new* value (§1). So `0x0C8` drops to a neighbour value for a short blip and then
returns to the user's value. The return edge is the one that should be felt.

```
per 0x0C8 frame (20 ms), U = OEM d4 & 0x30 this frame (S_USER):
  stale (S_AGE == 0) / no alert / U == 0     -> idle: no edit, S_PHASE = S_RUN = 0, S_HOLD -= 1
  S_RUN >= 250 (5 s)                         -> no edit (episode cap)
  else: S_RUN++, S_HOLD = 100 (2 s)
        S_PHASE 0..4  -> send X = Medium if U == Low, else one step lower (High->Med, Med->Low)
        S_PHASE 5..74 -> send U
        S_PHASE = (S_PHASE + 1) % 75             # re-trigger every 1.5 s
```

| constant | value | why |
|---|---|---|
| BLIP | 5 frames = 100 ms | several IPMA cycles (`0x0C8`→`0x0A5` latency 17–42 ms) |
| PERIOD | 75 frames = 1.5 s | the preview lasts ~1.3 s |
| AGE | 50 frames = 1.0 s | ~8 missed `0x361` frames (121 ms) before the alert is treated as stale |
| HOLD | 100 frames = 2 s | echo hold after the last active frame |
| RUNMAX | 250 frames = 5 s (test build) / **100 frames = 2 s (r2)** | r2: dips at frames 0 and 75 only, so at most two vibrations per event; alerts seen 1.9–2.8 s |

A typical 2 s alert gives two blips (at 0 s and 1.5 s), so two previews at the user's strength.
When the alert ends, the value is already U, so nothing extra happens.

**Echo hold.** The IPMA echoes the effective intensity in `0x1B5`, and the BCM gateways it to the
IPC in `0x2A7` (d7, mask `0x30`). Intensity mirroring in the IPC was never checked, so for 2 s
after activity the IPC sees its own value and the stored setting cannot drift.

**Scratch** `0x40011020..25` (`S_ALERT`, `S_AGE`, `S_USER`, `S_PHASE`, `S_HOLD`, `S_RUN`) lies
inside the 5056-byte zero-reference run `0x40011000..0x400123C0` (`scratch_ram.md`) and is clear
of the r1 bytes `0x40011000..11`. Registers used are r0/r3/r4 (restored by the shared tail), with
mbreg read-only.

Caves: `0x119000` and `0x119800`, 1558 B each (r1: 1198 B). Both stay below `0x119800` and
`0x11A000` respectively.

### Verification (`04_verify.py`, ALL PASS)

| check | result |
|---|---|
| V1 block CRC-16 ×2, file CRC-32, internal sum8 | OK |
| V2 diff vs r1 | 785 body bytes, all inside caves/sum8/CRC-16; header: file_checksum only; hooks unchanged |
| V3 r1 bodies, disassembled from the artifact | 299 instructions per cave identical to r1; 6 DONE branches retargeted, exactly 1 → CTA |
| V4 Ghidra p-code **emulation of the artifact bytes**, both caves (r10/r29), against an independent model | idle; R and L alerts; user Low/Med/High (blip values); alert bit without its update bit ignored; stale after 50 frames; setting 0 untouched; RUNMAX cap (4 blips, last at frame 229); echo hold on, then released after HOLD; ungated mailbox untouched; acc-fix RES+→Set+ still works; registers preserved; displaced CS store replayed. 0 mismatches |

Emulator pitfall: Ghidra `EmulatorHelper.run()` loses the VLE context bit at the first taken
branch and then fails to decode. Single-step and call `setContextRegister(vle)` before every step
(`zz_emu_probe.py`).

## 5. On-car test plan

Capture **HS and MS together**, engine running, LDW intensity at your usual setting.

| # | do | expect | if not |
|---|---|---|---|
| T0 | key on, drive normally | no safe mode, r1 features unchanged, no vibration outside R | roll back to r1 |
| T1 | R, stationary, let traffic (or a walker) trigger CTA | `0x0C8` d4 bits 5:4 blip for 100 ms, then `0x0A5` follows, then the wheel vibrates at your intensity | if `0x0A5` follows but no torque: the PSCM gates the preview in R (**U1 fails**) |
| T2 | same, rolling back slowly | same | the PSCM gates on speed |
| T3 | watch the cluster setting after several alerts | your intensity is unchanged | echo hold or IPC mirror issue |

Still open:

- **U2.** Does the IPMA forward intensity with lane assist globally off, or in Aid-only mode?
  Test once with LA off.
- **U4.** The preview at U assumes the PSCM restarts on the X→U edge 100 ms after U→X. If it
  ignores changes while a preview runs, the felt strength is X (one step lower, or Medium when U
  is Low). On a torque trace the two cases look the same; on the wheel the difference may be
  noticeable.
- **U5.** IPMA NVM writes per change are unknown. The episode cap limits it to about 8 changes
  per alert.

If T1 fails, the PSCM gates the preview on gear or speed, and this lever is dead for CTA. The
only remaining route would be a real LDW-warning request in `0x0A5`, which the BCM cannot send.
