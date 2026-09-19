# Native RS-pair forward trace to the output-command layer

Scope: read-only `ghidra_proj_fullflash/BCM_OwnerFlash` / `cflash.bin`. Bit numbers below are LSB-based. No Ghidra or existing file was modified.

## Result

The native pair does **not** remain a pair downstream.

- `0x40003CB1.b7` (RS_A) has a closed indirect path to an OEM three-GPIO transaction:
  `RS_A.b7 -> 0x40003D12.b7 -> 0x40003D11.b7 -> 0x40003D0F.b2 -> PG11(data), PC2(clock)`.
  PC3 carries the independent `0x40003D0F.b6` alongside it.
- `0x40003C1E.b3` (RS_B) has no edge into that GPIO transaction. Its exact-bit readers are timeout, RS-state-machine, teardown, and reporting/bookkeeping consumers.
- Neither exact bit reaches any DSPI PUSHR producer. The previously unresolved generic call at `0x10DF76` is a continuation thunk; all 862 callers have a fall-through target, so it is not a hidden DSPI target.
- The GPIO order is MC14013B-compatible **D followed by an active-high clock pulse**, not a complementary asynchronous SET/RESET pair. The subsequent four-way bench test identifies the loads exactly: PG11 controls ignition, PC3 controls the fuel pump, and PC2 is their shared latch clock.

The ignition output is now identified and bench-proven. The four clocked combinations were:
`00` both off, `10` ignition only, `01` fuel pump only, and `11` both on (ordered
PG11,PC3).

## Every direct exact-bit reader

The reference census includes instructions outside Ghidra functions. References to each target are only READ/WRITE; there are no PARAM/DATA references that would pass either target byte by address. The downstream generic callback escape was separately recovered through its flash function-pointer table.

### `0x40003CB1.b7`

All 20 byte reads consume bit 7:

| sites | disposition |
|---|---|
| `0x06C0F2`, `0x06C5C8` | Build `0x40003D12.b7`; these are the only output-shadow producers. The value is forced high when the ignition code is at least 6, otherwise it follows RS_A.b7. |
| `0x0A7358`, `0x0A73B6` | RS/state reporting logic; `0x0A7358` is unswept. |
| `0x0ACD7A`, `0x0ACDAC`, `0x0ACF8C`, `0x0AD176`, `0x0AD198`, `0x0AD208`, `0x0AD22E`, `0x0AD25E`, `0x0AD264`, `0x0AD4F0` | Native RS state-machine tests and set/clear operations only. |
| `0x0AEA1A`, `0x0AEABE`, `0x0AEAD0` | RS teardown/cancel state only. |
| `0x0B3262`, `0x0B34AA`, `0x0B363C` | Unswept state/report-structure composition; no peripheral store. |

The four unswept exact readers are therefore `0x0A7358`, `0x0B3262`, `0x0B34AA`, and `0x0B363C`; none was lost by a function-only scan.

### `0x40003C1E.b3`

Of 41 byte reads, exactly 12 consume bit 3:

| sites | disposition |
|---|---|
| `0x059494` | 300-count timeout/debounce state (`0x40003C41.b0`), no hardware write. |
| `0x0ACD84`, `0x0ACDBA`, `0x0AD12A`, `0x0AD17C`, `0x0AD2CC`, `0x0AD2D2` | Native RS state-machine set/test/clear. |
| `0x0AEA26`, `0x0AEAC8`, `0x0AEADA`, `0x0AEC3E`, `0x0AEC44` | RS cancel/teardown tests and clears. |

All are in defined functions. The other 29 reads modify or extract other bits of the same byte and are not consumers of `.b3`.

## Closed indirect RS_A path

1. `0x06C0F2` / `0x06C5C8` extract RS_A.b7. The resulting bit written to `0x40003D12.b7` is `RS_A.b7` while ignition code `< 6`, otherwise forced `1`.
2. `0x06C5F0..0x06C5FE` (and equivalent update paths) copy `0x40003D12.b7` into `0x40003D11.b7`.
3. The signal-composer callback at unswept `0x02A16A` copies `0x40003D11.b7` into `0x40003D0F.b2` when `FUN_000233EE(0x18)` selects the live source; it clears the destination for selector 0 and holds it for values above 1.
4. That callback is not dead data: flash table slot `0x01DBB0` contains `0x0002A16A`; `FUN_0002A0B2` passes table base `0x01DB88` to generic dispatcher `FUN_00022EF6`; its recovered backward ingress reaches `APP_periodic_egress`.
5. A second copy sends `0x40003D11.b7` to `0x40003C61.b0` at `0x0F1A80` / `0x0F34E2`. Its exact-bit consumer (`0x0B6A8E`) remains state/reporting only; it has no hardware edge.
6. Other exact readers of D12/D11/D0F are state, diagnostics/DID, substitution, or reporting paths. The output-command exception is the GPIO composer below.

## Output command: two data lines plus a positive clock pulse

`FUN_00045274`, called from `APP_periodic_egress`, waits ten service calls and detects a change in `0x40003D0F.b2` or `.b6`. On change it executes, in order:

```text
0x452D8  extract D0F.b6
0x452DC  save b6 shadow
0x452DE  save b2 shadow
0x452E0  FUN_00042F68(b2) -> PG11 / pad107
0x452E6  FUN_00042F60(b6) -> PC3  / pad35
0x452EC  FUN_00042F58(1)  -> PC2  / pad34 high
```

On the next service state:

```text
0x452F4  r3 = 0
0x452F6  FUN_00042F58(0)  -> PC2 low
```

Thus both data values are established before PC2 rises, and PC2 is subsequently lowered. The application pad table independently confirms all three pads are AF0 GPIO outputs (`PCR=0x0300`). This is compatible with one or two D inputs sampled on a positive clock edge. It is not evidence of active-high SET/RESET pins: there is one clock-like pulse and no target-dependent complementary S/R pulse pair.

The earlier PG11-alone bench test does not exclude this transaction because it omitted the PC2 rising edge. Conversely, this sequence cannot be called the ignition output merely because it is the only surviving sequence: no schematic/net trace identifies its external device or load.

## DSPI/SBC disposition

The complete CPU-visible PUSHR census has five stores total: one generic PBL transfer, one application DSPI1 initialization word, and a fixed three-word DSPI1 PCS2 self-test transaction. None depends on either exact RS bit, and the exact RS reader graph has no unresolved computed-call route to a PUSHR producer. There is therefore no supported DSPI/SBC command candidate for this pair and no DSPI-form MC14013 SET/RESET or D/clock sequence.

## Bench proof

The verified sequencer `JV6T-14C094-AD_latch-clock-bench.VBF` exercised every
PG11/PC3 data combination with the OEM-style PC2 positive clock pulse:

- `PG11=0, PC3=0`: both outputs off;
- `PG11=1, PC3=0`: ignition on, fuel pump off;
- `PG11=0, PC3=1`: fuel pump on, ignition off;
- `PG11=1, PC3=1`: both outputs on.

This is the independent factorial result that binds the firmware transaction to the two
physical loads. It also explains why forcing PG11 alone previously did nothing: the MC14013B
requires the PC2 rising edge to capture the data.

## Evidence

- `24_rs_pair_consumers.py/.out`: complete source-byte reference census and direct-reader decompiles.
- `25_rs_shadow_chain.py/.out`, `27_rs_shadow_copies.py/.out`: D12/D11/D0F/C61 transitive copies and all readers, including unswept code.
- `26_rs_computed_thunk.py/.out`: closure of the generic `0x10DF76` computed thunk.
- `28_rs_gpio_sequence.py/.out`: exact GPIO instruction order and wrapper targets.
- `29..33`: composer function-pointer table, generic dispatcher, callback ingress, and periodic reachability.
- `34_rs_gpio_pad_config.py/.out`: pad configuration for PC2, PC3, and PG11.
- `17..23`: complete DSPI/PUSHR command census and target-reader reachability controls.
- `35_rs_pair_output_closure.py/.out`: compact bit-exact audit; 32 exact readers classified, four unswept RS_A readers included, zero pointer-escape reference types, and GPIO-chain assertions passed.
