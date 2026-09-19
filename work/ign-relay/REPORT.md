# BCM ignition-state CAN → internal state → output trace

Scope: read-only `ghidra_proj_fullflash/BCM_OwnerFlash` / `cflash.bin`. No Ghidra
state was saved. Signal names below are limited to the two names supplied in the task.

## Result

The two BCM-emitted MS-CAN signals converge on the same internal state byte:

```text
ignition supervisor fallthrough web 0x6A69A..0x6B5xx
  └─ 0x40002E3F  internal ignition/power code
     ├─ direct → MS 0x80 d2[4:0] PowerMode
     ├─ mirror 0x40002E41 → MS 0x80 d5[4:0]
     └─ FUN_0006B5F2 → 0x40002F07 → MS 0x3A0 d0[7:4] Ignition_Status
```

`0x40001D85` is a separate three-bit field packed into **0x80 d2[7:5]**. It is
not the named five-bit PowerMode field. This distinction matters because older notes
sometimes called `0x40001D85` “power_mode”.

## 1. CAN transmit bindings

Table evidence (`net_frame_maps.json` + `tx_signal_dict.json`), reproduced by
`01_trace_ignition_state.py`:

| Frame/signal | TX path | image/descriptor | internal source |
|---|---|---|---|
| MS `0x3A0` d0[7:4] Ignition_Status | CAN1 MB36, CS `0xFFFC42C0`, d0 mailbox `0xFFFC42C8` | image `0x40000A69`, descriptor `0x143DD0`, setter call `0x4D128` | `0x40002F07` |
| MS `0x80` d2[4:0] PowerMode | CAN1 MB5, CS `0xFFFC40D0` | image `0x400009FF`, descriptor `0x144258`, setter call `0x4C7A6` | `0x40002E3F` |
| MS `0x80` d5[4:0] mirror | same frame | image `0x40000A02`, descriptor `0x14435C`, setter call `0x4C7C6` | `0x40002E41` |
| MS `0x80` d2[7:5] separate field | same frame | image `0x400009FF`, descriptor `0x1439AC`, setter call `0x4C740` | `0x40001D85` |

`0x3A0` is unequivocally a **BCM TX frame**, not an RX input: MB36 is TX and its
frame image is `0x40000A69`. The old dead RX image `0x400006D0` must not be used.

## 2. Backward trace to the state variable

### Direct state

`0x40002E3F` has 642 resolved references in the owner project: 621 reads and 21
writes. `0x40002E41` is its mirror (20 write sites plus one write in a separate
initialization path). The writers are a sweep-split supervisor web rather than one
ordinary function. Important concrete sites:

- `ign_code_commit_epilogue @ 0x6A69A`: stores the incoming byte at `0x6A6A2`
  to `0x40002E3F` and at `0x6A6A4` to `0x40002E41`, then raises the TX dirty flags.
- `ign_branch_emit_1_RS`: writes the mirror at `0x6A9FE` and the primary at
  `0x6AA00`.
- Other writers occupy `0x6A7F6..0x6B532`; two additional initialization/runtime
  sites exist at `0x2F064` and in the same supervisor family.

There is **no complete single writer hook** unless every supervisor arm is covered.
`0x6A69A` is a useful experimental commit hook but is only one of 21 primary-cell
stores.

### `0x3A0` derivation

`FUN_0006B5F2 @ 0x6B5F2` is the sole writer of `0x40002F07` (`0x6B632`). Its
exact condition is:

```c
if (cell_0x40002E40 == 3) {
    if      (ign_code < 4)       status = 1;
    else if (ign_code - 4 < 2)   status = 2;   // input 4..5
    else if (ign_code - 6 < 2)   status = 4;   // input 6..7
    else if (ign_code == 9)      status = 8;
    else                         status = 0;
} else {
    status = 0xF;
}
*(u8 *)0x40002F07 = status;
```

Thus Run on `0x3A0` is not an independent state: it is the mapped result of
`0x40002E3F ∈ {6,7}` while `0x40002E40 == 3`.

## 3. Forward trace toward physical outputs

### A. Ignition code to wake/output shadows

`FUN_000B7C0A @ 0xB7C0A` reads `0x40002E3F` at `0xB7C0E` and branches at
`0xB7C12/0xB7C14`:

```c
if (ign_code < 6 && (rs_active_flag & 1) == 0) {
    wake_shadow_A &= 0x7F;    // 0x40003D14 bit 7
    wake_shadow_B &= 0x7F;    // 0x40003D15 bit 7
    state = shutdown;
} else {
    wake_shadow_A |= 0x80;
    wake_shadow_B |= 0x80;    // where the mirror is valid
    // timed hold state machine
}
```

The pointer-resolved reference manager independently resolves the function's accesses
at `0xB7C9C/B7CB0` to `0x40003D15` and at `0xB7CBE/B7CDC` to
`0x40003D14`. This is the strongest direct forward edge from the common ignition
code into output-oriented RAM.

Caveat: the shadows have many writers (31 for D14, six for D15), so writing the RAM
byte once is not a complete hold strategy. A semantic hook at the load/branch is
cleaner.

### B. Proven physical PCM-ignition output choke point

The owner image contains one pad-124/PH12 wrapper:

```text
FUN_00042F50:
  0x42F50  se_mr r4,r3
  0x42F52  se_li r3,0x7C
  0x42F54  e_b   0x3B4D2       bytes 79 FF 85 7E

FUN_0003B4D2:
  GPDO[pad] = value
```

So the physical register is **SIUL GPDO124 `0xC3F9067C`**. Existing bench evidence
identifies this as the PCM ignition/run wire (high = 12 V, low = 0 V). The wrapper
is reached indirectly at `0x37A16` from `FUN_000378DA`, which walks a fixed 16-slot
actuator table in flash at `0x16A58..0x16AD7` and invokes selected callbacks with
argument zero.

The exact static edge from `0x40003D14/D15` to the dispatcher's dynamic trigger mask
remains open. The callback identities are fixed in flash, but per-slot event/state bytes
and the trigger mask are runtime values. Therefore the following is proven:

- `ign_code` controls D14/D15 bit 7 in `FUN_000B7C0A`;
- `FUN_00042F50` is the unique PH12/GPDO124 write choke point;
- PH12 is the physical PCM-ignition output by bench test;

but the intermediate D14/D15 → dispatcher-mask handoff is **not statically closed**.
Do not claim the reference-manager null between them disproves an indirect path.

### C. Remote-start relay pair (candidate non-GPDO path)

`APP_rs_machineA` asserts these together:

- `0x40003CB1 |= 0x80` at `0xACDB0`;
- `0x40003C1E |= 0x08` at `0xACDBE`.

It clears the pair at `0xACD82/0xACD8C` and
`0xAD17A/0xAD180`; teardown also clears them at
`0xAEAD8/0xAEAE4`. These cells do not directly reach the ordinary GPDO fan-out,
so a timer/indirect/SPI path remains possible. They are valid state-level hook/probe
points, not yet a named physical channel from static analysis alone.

## 4. Timer-channel findings and correction

`FUN_0003BEEC` does dispatch a logical channel through a runtime record:

```text
base = *(u32 *)0x40004204;        // POINTER, not the record array itself
rec  = base + logical_channel*0x1C;
hwunit = rec[0];
```

Hardware selection is:

- `hwunit < 0x20`: eMIOS0;
- `0x20..0x3F`: eMIOS1;
- `0x40..0x47`: PIT;
- `0x48..0x4B`: STM;
- `>=0x4C`: the remaining peripheral branch.

The force/service condition is `rec+4 bit1 || service[logical_channel].bit0`.
For logical channel 9 the service byte is exactly **`0x4000760C`**
(`0x400075C4 + 9*8`).

A previously-unswept output routine at `0x3857C` loads **logical channel 9** at
`0x38594` and arms it at `0x385C2` or `0x38626`. It then dispatches a 16-bit
actuator mask through `FUN_000378DA` at `0x385E6` / `0x3864A`. Across the image,
short controlled backward walks find nine proven immediate-channel-9 arm calls, one
clear, one service and one unservice call.

This makes channel 9 a concrete hook/probe point, but **not proof that channel 9 is
the ignition relay**. The surrounding helpers show channel 9 schedules the next
actuator event: `FUN_00037762(current_value)` builds/clears an actuator bitmask and
`FUN_000376CA()` finds the next threshold. It is likely the timebase for the actuator
scheduler, while the actual physical output is the callback selected in the mask.

Critical correction to older notes: `0x40004204` is a pointer. The live channel-9
hardware byte must be read as:

```text
p = *(u32 *)0x40004204
hwunit9 = *(u8 *)(p + 9*0x1C)
```

Reading `0x40004204 + 9*0x1C` directly is wrong. The flash structure reachable from
`0x17050` is a different configuration graph and cannot substitute for this live
record. Until `hwunit9` is read, eMIOS1/PIT/STM cannot be selected among the remaining
candidate timer blocks.

## 5. Candidate hook/probe points

Ranked by what they control:

1. **Physical PCM ignition wire:** `0x42F54` (`e_b 0x3B4D2`) in unique wrapper
   `FUN_00042F50`; force wrapper argument to 1 under a default-off gate. This is the
   narrowest physical-output hook.
2. **Semantic wake/output gate:** `0xB7C0E` load or the `0xB7C12/0xB7C14`
   threshold branch in `FUN_000B7C0A`; preserves all downstream state-machine work.
3. **Only 0x3A0 reporting:** setter call `0x4D128`, or sole derived-cell store
   `0x6B632`. This changes CAN reporting, not the physical output.
4. **Only 0x80 PowerMode reporting:** setter calls `0x4C7A6` and `0x4C7C6`.
   Both must be handled to keep d2 and d5 consistent.
5. **Common internal state (experimental):** supervisor commit `0x6A69A`, with the
   explicit limitation that 20 other primary-cell writers exist.
6. **RS relay state:** pair sites `0xACDB0/0xACDBE` (assert) and the paired clear
   sites listed above. These are upstream state hooks; hardware endpoint unresolved.
7. **Timer/actuator scheduler:** logical channel-9 arm sites `0x385C2/0x38626`,
   common hardware dispatch `FUN_0003BEEC`, service bit `0x4000760C`, and actuator
   dispatcher `FUN_000378DA`. Use as instrumentation points; do not treat channel 9
   as the load output without reading `hwunit9` and correlating the selected mask bit.

## 6. Strongest remaining physical candidate: actuator-table slot 14

A direct big-endian decode of the table actually walked by `FUN_000378DA` corrects the
older "RAM-built callbacks" assumption. The 16 records are fixed in flash at
`0x16A58..0x16AD7` (`flags:u32, callback:u32`, stride 8). Only the final two slots
have the dispatch-enable bit (`flags` first byte bit 2) and non-stub physical callbacks:

| slot | record | flags | callback | physical output |
|---:|---:|---:|---:|---|
| 14 | `0x16AC8` | `0x24000000` | `FUN_00042F48` | pad `0x47` = **PE7**, GPDO `0xC3F90647` |
| 15 | `0x16AD0` | `0x24000000` | `FUN_00042F50` | pad `0x7C` = **PH12**, GPDO `0xC3F9067C` (proven PCM wake) |

Slots 0–13 point to the no-op `FUN_00036F90` or have the dispatch-enable bit clear.
The two enabled records have identical flags and adjacent one-line wrappers. Therefore
**PE7/pad 71 is the strongest static candidate paired with the already-known PCM-wake
output**. This is not yet proof that PE7 alone is the ignition relay: the earlier active
one-pad GPDO sweep included pad 71 and did not actuate it.

The novel surviving hypothesis is **combination gating**: the physical ignition path may
require PE7 and PH12 asserted together. A one-pad-at-a-time sweep cannot test that. Two
bench images were built:

1. `JV6T-14C094-AD_pad71-ignrelay-bench.VBF` — PE7 alone, retained as an isolation/control
   image even though the previous sweep makes a positive result unlikely.
2. `JV6T-14C094-AD_dual-actuator-bench.VBF` — hooks both table callbacks and forces PE7 +
   PH12 together. This is the decisive new experiment.

Both use arm byte `0x40011060`: `0` = OEM, `1` = force high, `2` = force low. The dual
image's hooks are `0x42F4C` (OEM `79 FF 85 86`) and `0x42F54` (OEM `79 FF 85 7E`),
sharing cave `0x11A000`. Ghidra assembled and round-tripped both hooks and the cave;
internal sum8, every block CRC-16, file CRC-32, rebuilt-image disassembly and OEM-diff
scope all pass. Dual-image SHA-256:
`533f634eaa8cada5453d1d8e984120aca842d79f95c535be08e86b920bfaa190`.

## 7. Bench result: PE7 + PH12 combination excluded

The operator flashed `JV6T-14C094-AD_dual-actuator-bench.VBF` and asserted the dual-high
arm. **Only the already-known PCM-wakeup output energized; the Ignition Relay Output did
not.** Therefore:

- PH12 behaved as the positive control, proving that the cave was armed and executing;
- PE7 did not actuate the target;
- simultaneous PE7 + PH12 assertion did not actuate the target;
- the remaining ordinary-GPDO combination suggested by actuator-table slots 14/15 is
  conclusively excluded on the bench.

Do not spend another flash cycle on PE7, PH12, or another one-pad GPDO sweep.

## 8. eMIOS1 excluded statically against the exact target data sheet

The complete 17-record timer configuration at `0x16E70` contains only three eMIOS1
hardware units: ch16, ch0 and ch24. Their sole package routes are PG7/AF1, PG14/AF1
and PG1/AF2. The application pad table configures all three pads with PCR `0x0100`
(`PA=AF0`, GPIO), so those eMIOS channels cannot reach package pins.

This was cross-checked against the target's local STMicroelectronics data sheet
`DS_spc560b64l7.pdf`, Table 6—not a substitute NXP-family document. Text extraction
found exactly one package route each for `E1UC[0]`, `E1UC[16]`, and `E1UC[24]`.
Therefore eMIOS1 is closed without a flash experiment; remuxing the pins would invent
a non-OEM path. Full evidence: `16_emios1_conclusion.md`.

PIT and STM records are internal software timers and cannot directly drive package pins, so
there is no physical-output bench hook to pursue there. Continue with the indirect consumer
of `0x40003CB1` bit 7 + `0x40003C1E` bit 3 and re-open DSPI/SBC as a transient
latched-command path. Preserve the MC14013B clue: test active-high SET/RESET pulses or D plus
a rising clock, not only held levels.

## 9. RS_A closes to an OEM D/data + clock GPIO transaction

The exact-bit census resolved all 20 readers of `0x40003CB1.b7` and all 12 readers
that actually consume `0x40003C1E.b3`, including unswept code. RS_B (`3C1E.b3`) is
state/timeout/teardown bookkeeping only. RS_A has this closed path:

```text
0x40003CB1.b7 -> 0x40003D12.b7 -> 0x40003D11.b7 -> 0x40003D0F.b2
```

`FUN_00045274`, reached from `APP_periodic_egress`, then performs:

```text
PG11/pad107 = D0F.b2
PC3 /pad35  = D0F.b6       # independent second data value
PC2 /pad34  = 1            # positive clock edge
next service: PC2 = 0
```

All three pads are OEM-configured AF0 GPIO outputs. The boot-time control sequence
`0x4530C/0x45312/0x45320` independently emits `PC3=0; PC2=1; PC2=0`, providing a
probe-placement and bandwidth control. No target-dependent DSPI PUSHR command exists.

This is strongly compatible with two latched data outputs clocked together. The bench
four-way test closed the identity exactly:

| command | PG11 | PC3 | ignition | fuel pump |
|---:|---:|---:|---|---|
| 1 | 0 | 0 | OFF | OFF |
| 2 | 1 | 0 | ON | OFF |
| 3 | 0 | 1 | OFF | ON |
| 4 | 1 | 1 | ON | ON |

Therefore PG11 is ignition data, PC3 is fuel-pump data, and PC2 is their shared positive-edge
MC14013B clock. The earlier single-pad negatives occurred because data was changed without the
required clock edge. The ignition output path is now statically closed and bench-proven.
Full static evidence: `36_rs_pair_output_conclusion.md`; bench sequencer and verifier: `37..39`.

## Evidence files

- `01_trace_ignition_state.py` / `.out`: TX bindings, RAM references, derivation,
  output functions, timer dispatcher and controlled direct-intersection scan.
- `02_channel9_and_hooks.py` / `.out`: unswept channel-9 routine, service byte,
  channel-table pointer writers and helper decompiles.
- `03_wake_and_pad_evidence.py` / `.out`: pointer-resolved wake-shadow accesses and
  exact PH12 wrapper/HAL instructions.
- `04_ign_state_consumers.py` / `.out`: 374 ignition-state reader functions scanned;
  controls pass; output-facing RAM writers enumerated with call-depth scope and holes stated.
- `05..07`: PE7-only Ghidra assembly, VBF build and rebuilt-image verifier.
- `08..10`: dual PE7+PH12 Ghidra assembly, VBF build and rebuilt-image verifier.
  `10_verify_dual.out` records all integrity and disassembly checks passing.
- `11..16`: complete timer-record decode, target-cell call scan, pad-init proof and
  exact-target-datasheet closure of all three eMIOS1 package routes.
- `17..36`: DSPI command census, exact RS-pair reader classification, indirect shadow
  chain, callback-table ingress, and the closed PG11/PC3 plus PC2-clock transaction.
