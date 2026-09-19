# Transient off-chip output check: DSPI / SBC

Scope: read-only `ghidra_proj_fullflash/BCM_OwnerFlash` plus the exact target data sheet
`DS_spc560b64l7.pdf`. No Ghidra state or existing file was modified. This pass treats a steady
idle PUSHR snapshot as non-exclusion and instead enumerates every static PUSHR producer.

## Conclusion

No ignition-state or RS-cell path reaches a DSPI transmitter in the resolved graph, and the
complete static PUSHR census contains no target-dependent complementary SET/RESET pulse pair or
D-plus-clock transaction. DSPI therefore provides **no supported ignition-output bench drive** in
this image.

This is a strong static negative, not a behavioural impossibility proof. The ignition walk still
has unresolved computed calls; those holes are quantified below. The RS result is substantially
tighter: `0x40003CB1` has no computed-call hole in its depth-12 reachable set, and
`0x40003C1E` has one generic unresolved computed call.

The old note calling `0xC3F94000` “DSPI1/SBC” is address-wrong. The code's actual DSPI instances
are **DSPI0 `0xFFF90000`** and **DSPI1 `0xFFF94000`**. Thus an idle dump at `0xC3F94000` neither
includes nor excludes transient DSPI traffic; it did not inspect PUSHR at all. Even an idle dump of
the real `0xFFF94034` would remain non-exclusion because every transfer below is transient.

## Complete PUSHR census and exact traffic

Only five static instructions write a PUSHR register:

| instance | PUSHR site | true entry / callers | exact command or construction | classification |
|---|---:|---|---|---|
| DSPI1 | `0x007248` | generic PBL transfer `FUN_000071EE`; direct callers `0x006F88`, `0x006FBA`, `0x007076` | `record[param1].push_prefix OR payload` | PBL-only generic transport |
| DSPI1 | `0x110F30` | `FUN_00110EC8`; calls `0x110FBE`, `0x111522` | `0x00010000 OR *(u16 *)0x40000072`; sole writer initializes the cell to `0x0300`, hence ordinary word `0x00010300` | application hardware init/re-init, PCS0 |
| DSPI1 | `0x11133E` | `FUN_001112CA`; call `0x1115D0` | `0x80040003` | first word, PCS2 held |
| DSPI1 | `0x11136A` | same | `0x80040004` or `0x800400A8`, selected by the routine's self-test conditions | second word, PCS2 held |
| DSPI1 | `0x111382` | same | `0x00040000` | final zero-data word / PCS2 release |

There is **no DSPI2 PUSHR writer**. DSPI0 data uses the same generic PBL store at `0x007248`,
selected by configuration record 2.

The target data sheet independently confirms the application DSPI1 routes selected by the code:
PH0=`SIN_1`, PH1/AF2=`SOUT_1`, PH2/AF2=`SCK_1`, PH3/AF2=`CS0_1`, and PD15/AF1=`CS2_1`.
The application routines program exactly those PCR/PSMI routes.

### PBL configuration records and commands

The three valid records at `0x006C80`, stride `0x14`, select:

- record 0: DSPI1, CTAR `0xFA030002`, PUSHR prefix `0x00010000` (PCS0);
- record 1: DSPI1, CTAR `0xB8030002`, PUSHR prefix `0x10000000`;
- record 2: DSPI0, CTAR `0x78AC1124`, PUSHR prefix `0x10080000` (PCS3).

`PBL_pads_bootmode` calls `PBL_pad_pulse(0x2E50)` 20 times at `0x006E2C`, producing DSPI1
word `0x00012E50`, then calls `PBL_transceiver_config` at `0x006E36`. Other PBL DSPI1/PCS0
payloads are `0x4000`, `0x7000` (twice), `0x6FFF`, `0x2000`, `0x0F00`, `0x2C00`, `0x4C50`,
`0x2F50`, and another `0x0F00`, at the direct call sites printed in `20_dspi_call_context.out`.
These form an off-chip protocol but are PBL state/re-entry traffic, not reads of any target cell.

The inferred companion-transceiver/SBC path is actually **DSPI0**, not DSPI1:

```text
PBL_pads_bootmode call 0x006E36
  -> PBL_transceiver_config 0x006FCC
  -> builders 0x007014 / 0x007082 / 0x007054
  -> generic transfer 0x0071EE
  -> DSPI0.PUSHR store 0x007248
```

Its exact PUSHR words are:

```text
0x10088400
0x10088500
0x100800F3
0x100801F7
0x10080277
```

The last three are the code's packing of constant `0x777377`. This is a positive control proving
that the census sees both command construction and a real transient off-chip sequence even though
PUSHR will later read idle.

## Target-cell trace

Resolved reader counts match the earlier work:

- ignition `0x40002E3F`: 374 reader functions;
- RS A `0x40003CB1`: 10 reader functions;
- RS B `0x40003C1E`: 30 reader functions.

A resolved CALL/JUMP walk to depth 12, with true DSPI entries (not the sweep-split interior
functions) as targets, found **zero paths for all three cells**. It includes Ghidra-resolved
computed calls. Positive control: seven computed calls at `0x000F64`, `0x000F82`, `0x000FEA`,
`0x001080`, `0x0010A6`, `0x0010C8`, and `0x0010E6` resolve through the PBL function-pointer cell
to `PBL_spi_read_reg @ 0x006F98`, proving the same instrument can recover a table/pointer-driven
DSPI edge.

Computed-call coverage at depth 12:

| source | reachable functions | computed sites | resolved | unresolved | resolved DSPI targets |
|---|---:|---:|---:|---:|---:|
| ignition | 1577 | 105 | 60 | 45 | 0 |
| RS `0x40003CB1` | 14 | 0 | 0 | 0 | 0 |
| RS `0x40003C1E` | 50 | 1 | 0 | 1 (`0x10DF76`) | 0 |

The DSPI1 PCS0 payload cell `0x40000072` has exactly two direct references: constant writer
`0x0349E2` and reader `0x110F26`. No target-reader path reaches either payload-reference function
to depth 8. The PCS2 sequence uses only fixed words plus self-test inputs near `0x40000068..A0`;
it does not read the ignition or RS cells.

## MC14013B sequence check and identity separation

- No target-dependent DSPI code emits two complementary active-high SET and RESET pulses.
- The DSPI1 PCS2 traffic is a three-word SPI transaction (`3`, then `4`/`A8`, then `0`) with chip
  select continuity/release. It is not evidence of two separately driven latch S/R pins.
- It also cannot be claimed as a bare D-plus-positive-clock drive: SPI clocks many serial bits and
  the firmware reads a response; no board-level binding to MC14013B D/CLK was established.
- The PBL DSPI0 sequence is the existing companion-transceiver/SBC configuration path.
- The known MC14013B fact belongs to the **fuel-pump relay hardware only**. Nothing in this trace
  binds the DSPI0 SBC, DSPI1 PCS0 device, or DSPI1 PCS2 device to either the fuel pump or the
  ignition relay. Those identities remain separate.

## Bench hook disposition

No active-drive hook is justified: none of the OEM DSPI transactions is tied to the ignition or RS
state, and forcing an unknown off-chip command would be less safe than the already-excluded GPIO and
eMIOS tests.

If instrumentation is wanted, the one safe OEM-path candidate is **observation-only** at
`0x11136A`: mirror the exact second PCS2 PUSHR word (`0x80040004` or `0x800400A8`) to unused,
pre-validated scratch RAM and replay the original store unchanged. This preserves OEM timing and
payload, while proving whether the transient sequence executes on the bench. It is not an ignition
actuation hook and should not be represented as one.

## Remaining holes

1. The ignition reader graph has 45 unresolved computed sites at depth 12; static pointer recovery
   did not connect any to DSPI, but dynamically constructed targets cannot be excluded absolutely.
2. The RS `0x40003C1E` graph has one unresolved generic computed call at `0x10DF76`.
3. Board-level destinations of DSPI1 PCS0 and PCS2 are unnamed from the permitted evidence.
4. The DSPI census covers CPU-visible PUSHR writes. A hidden eDMA destination would require a
   `0xFFF94034` destination pointer; no such static literal/reference appears, but a runtime-built DMA
   TCD remains a theoretical hole.
5. No scope capture correlated any DSPI edge with ignition/RS transitions. The result is therefore
   a controlled static exclusion of a supported firmware path, not electrical proof that no external
   logic could ever share these wires.

## Evidence

- `17_dspi_trace.py/.out`: complete DSPI register/PUSHR census, target-reader walk, base correction.
- `18_dspi_payloads.py/.out`: configuration records, payload-cell trace, exact listings and PBL builders.
- `19_dspi_split_and_commands.py/.out`: true entries, split-function correction, packed command decode.
- `20_dspi_call_context.py/.out`: true-entry callers and depth-12 target walk.
- `21_spc560_datasheet.txt`: local text extraction of the exact target data sheet for DSPI pin routes.
- `22_dspi_computed_holes.py/.out`: resolved/unresolved computed-call accounting and positive control.
