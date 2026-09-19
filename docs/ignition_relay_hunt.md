# ignition_relay_hunt.md — consolidated state of the ignition-output search

Goal: find/hold the BCM output that gates PCM ignition (default-ACTIVE; app pulls it OFF at boot;
active in PBL/programming-session state).

## CONCLUSIVELY EXCLUDED (by live bench test, not inference)
| Mechanism | How tested | Result |
|---|---|---|
| All 256 SIUL GPDO pads | pinpoke sweep 0x00-0xFF (active-drive cave) | other relays clicked; NOT ignition |
| PE7/pad 71 + PH12/pad 124 together | dual wrapper-hook cave; PH12 was positive control | only PCM wakeup energized; NOT ignition |
| Full 13-pad SBL-high GPDO set held at SBL-exact PCR+GPDO | all13 cave | value2 dropped INTERIOR LIGHT relay (pad 0x85); NOT ignition |
| PG11 (0x6B) alone, SBL-exact PCR+GPDO | pg11 cave | nothing |
| eMIOS module 0 active channels (7,18,20,21,22) forced to SBL vals | emios cave | nothing |
| eMIOS module 1 | complete 17-record decode + `DS_spc560b64l7.pdf` pin-route check | all three E1UC pads are OEM-muxed AF0 GPIO; no package-pin path |
| UDS 0x2F IOControl, 69 DIDs, security L3 unlocked (secret CD0D52F64D) | sweep, auto-length | no DID reaches the trio/PG11 |
| DSPI1 / SBC (0xC3F94000) | SBL dump | IDLE (MCR=0, PUSHR=0) -> not a steady driver |
| 0xFFF38000 | SBL dump (partial) | = SWT WATCHDOG, red herring |

## KEY MECHANISM (FUN_0003beec — channel -> hardware register)
A logical channel (runtime record array selected through `DAT_40004204`, stride `0x1C`;
byte 0 = hardware unit) maps through a common timing abstraction. Only eMIOS units can
reach package pins; PIT and STM entries schedule software events and are not relay outputs:
```
hwunit < 0x20 -> eMIOS0 UC @0xC3FA0020 + ch*0x20   [dumped/tested]
0x20..0x3F    -> eMIOS1 UC @0xC3FA3C20 + ch*0x20   [excluded: all OEM pads muxed GPIO]
0x40..0x47    -> PIT       @0xC3FF0100 + n*0x10     [internal scheduler; no package output]
0x48..0x4B    -> STM       @0xFFF3C000 + n*0x10     [internal scheduler; no package output]
>= 0x4C       -> RTC/SBC/DSPI-backed branch          [off-chip/latched path remains]
```
Per-channel enable also gated by DAT_400075c4[ch*8] bit0 (the "service" flag set by FUN_0003b65c).

## SBC/eMIOS channel usage (FUN_0003b60a set / FUN_0003b63e clear / FUN_0003b65c service)
channels seen: 1,2,3,4,5,6,7,8,0xA,0xB,0xE,0xF,0x13
- ch8: FUN_000577d4 sets it once (guard DAT_4000463a), timeout 5999999; gated by FUN_00040f9a.
- ch0xB: FUN_00040ca6 (the programming-session relay assert) — drove a DIFFERENT relay on bench.
- Flash cfg table 0x17050 (stride 0x20) byte0 per channel: ch8=0x6B ch9=0x0A ch10=0x61 ch11=0x67
  (WARNING: this is a DIFFERENT table from DAT_40004204; do not assume byte0 here == hwunit used
  by FUN_0003beec. This conflation caused wrong pin inferences.)

## SBL SIUL dump facts (backup_C3F90040_00000840_...bin) — bootloader/ignition-ACTIVE state
13 GPDO pads high: PA5 PA7 PB2 PC6 PC8 PD12 PD14 PD15 PE13 PG11 PI5 PJ0 PJ1 (all PCR=02xx output).
App-running (from shadow 0x40003D14=0x08): PI5(b3)=high held, PJ1(b6)=low, PG11=low.
pad 0x85 (PI5) CONFIRMED = interior light relay (bench). Not our target.

## eMIOS module 0 dump (backup_C3FA0000_0400) — active UC channels 7,18,20,21,22 (MODE=01,EDPOL=1).
## SWT dump (0xFFF38000): CR=FF00000E TO=0x7D00 WN=0x3E80 CO=live — watchdog, ignore.

## Tooling built (all round-tripped, integrity-verified)
- SBL peripheral reader: work/sbl-upload/build_backup_reader.py --start --length (reads ANY addr incl
  peripheral; plain lwz). NOTE: some peripheral offsets fault the read and stall the stream
  (0xFFF38018+ stalled) -> keep ranges to known-safe register windows; recover partial from .can.log.
- Peek service CANNOT read peripheral space (returns 0xEEEEEEEE); SRAM/flash OK.
- Caves (arm-gated, poke bytes 0x40011060..69): pin124, shutsup, pwmde, ign(0x17E), powermode,
  pinpoke, relayassert(prog-session repro), triple, pg11, all13, emios. VBFs in work/pwpck-bcm/.

## NOT YET DONE (remaining leads, in priority order)
1. Trace the indirect consumers of `0x40003CB1` bit 7 and `0x40003C1E` bit 3 into
   the output-command layer. These cells are asserted together by the native RS machine and
   are the strongest state-level ignition/power pair, but their hardware endpoint is unresolved.
2. Re-open the DSPI/SBC path as a **transient latched-command** path. The SBL snapshot showing
   idle DSPI registers excludes a steady hold only; it does not exclude a short command that
   leaves an off-chip latch or MC14013B in its new state.
3. Search for MC14013B-style sequences: active-high SET or RESET pulses, or a D level followed
   by a rising CLOCK edge. Do not assert SET and RESET simultaneously.
4. **RS_A forward path is now closed to a three-GPIO latched transaction:**
   `0x40003CB1.b7 -> 0x40003D12.b7 -> 0x40003D11.b7 -> 0x40003D0F.b2`.
   `FUN_00045274` writes PG11/pad107 from D0F.b2, writes PC3/pad35 from the
   independent D0F.b6, then pulses PC2/pad34 high and low. This is structurally
   compatible with two D inputs sampled by a clock, including a possible MC14013B
   implementation. `0x40003C1E.b3` does not join this path and is state/teardown only.
5. Physically continuity-test MC14013B D1 pin 5, Clock1 pin 3, D2 pin 9 and Clock2
   pin 11 against PG11, PC3 and PC2. Then identify which Q/Q-bar output feeds the
   fuel-pump relay and whether the other half feeds ignition. Until that net binding
   exists, do not call this trio either relay.

## Bench sequencer built

`work/ign-relay/JV6T-14C094-AD_latch-clock-bench.VBF` hooks the periodic output fan
at `0x4135C` and drives the OEM GPIO transaction over three periodic ticks: data with
PC2 low, PC2 high, then PC2 low. Command byte `0x40011100` selects:

- `0`: idle/re-arm;
- `1`: PG11=0, PC3=0;
- `2`: PG11=1, PC3=0;
- `3`: PG11=0, PC3=1;
- `4`: PG11=1, PC3=1.

Scratch `0x40011100..02` has zero firmware references. The cave preserves its scratch
registers and replays the displaced OEM instruction before returning to `0x41360`.
Ghidra assembly/re-disassembly, command simulation, expected OEM diff, internal sum8,
all block CRC-16 values and file CRC-32 pass. SHA-256:
`3927ec720b1e5742cab78370b4728365ac882f1f9fd1602d19c4d3545ed06e41`.

## Bench result — ignition and fuel-pump outputs identified

The operator tested all four clocked combinations on the bench:

| command | PG11 | PC3 | ignition output | fuel-pump relay |
|---:|---:|---:|---|---|
| `1` | 0 | 0 | OFF | OFF |
| `2` | 1 | 0 | **ON** | OFF |
| `3` | 0 | 1 | OFF | **ON** |
| `4` | 1 | 1 | **ON** | **ON** |

This closes the hardware identity:

- **PG11 / pad107 / MCU pin139 is the ignition-relay latch data input.**
- **PC3 / pad35 / MCU pin144 is the fuel-pump-relay latch data input.**
- **PC2 / pad34 / MCU pin145 is their shared positive-edge latch clock.**
- The MC14013B latches both outputs; a held GPIO level alone is insufficient without
  the PC2 rising edge. This explains the earlier one-pad sweep negatives.

The firmware path that drives the Ignition Relay Output is therefore:

```text
0x40003CB1.b7
 -> 0x40003D12.b7
 -> 0x40003D11.b7
 -> 0x40003D0F.b2
 -> FUN_00045274
 -> FUN_00042F68(PG11 data)
 -> FUN_00042F58(PC2 clock high, then low)
 -> MC14013B
 -> ignition relay output
```

The sibling fuel-pump request is `0x40003D0F.b6 -> FUN_00042F60(PC3)`, clocked by
the same PC2 pulse. Bench command `2` is the minimal proven ignition-only actuation;
command `3` is its fuel-only negative control.

## Conclusion

The requested firmware driver is identified and bench-proven. It is not a direct relay GPIO:
firmware presents the ignition request on PG11 and commits it with a PC2 rising edge into the
external MC14013B latch. The narrow firmware hook points are `FUN_00045274` for the complete
transaction, `FUN_00042F68` for ignition data, and `FUN_00042F58` for the shared clock.
