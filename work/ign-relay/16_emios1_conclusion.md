# Application eMIOS1 ignition/RS-output check

Scope: read-only `ghidra_proj_fullflash/BCM_OwnerFlash` / `cflash.bin`. No PIT/STM analysis was performed.

## Conclusion

Application eMIOS1 is **conclusively empty as a package-pin output path** for the ignition state `0x40002E3F` and RS relay cells `0x40003CB1` / `0x40003C1E`.

The application has only three runtime eMIOS1 records. All three corresponding package pads are configured as AF0 GPIO, not eMIOS. The target's actual STMicroelectronics `DS_spc560b64l7.pdf` data sheet lists exactly one package-pad route for each of these eMIOS1 channels, so none can reach a package pin in the application configuration.

No active-drive eMIOS1 bench hook is justified. Forcing the UC registers without changing PCR muxing cannot drive a pin; changing PCR muxing would create a non-OEM route and would not be a valid test of an application output. The safe result is to spend no flash cycle on eMIOS1 and move to the next unresolved peripheral class separately.

## Decoded runtime records

`APP_mcu_driver_init` passes the static header at `0x16E68` to `FUN_0003B542`. The header is:

```text
count = 17
record pointer = 0x00016E70
record stride = 0x1C
byte +0 = hwunit
```

Only these records select eMIOS1:

| logical | record | hwunit | physical UC | CADR | CBDR | CCR | CSR |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 7 | `0x16F34` | `0x30` | eMIOS1 ch16 | `0xC3FA4220` | `0xC3FA4224` | `0xC3FA422C` | `0xC3FA4230` |
| 14 | `0x16FF8` | `0x20` | eMIOS1 ch0 | `0xC3FA4020` | `0xC3FA4024` | `0xC3FA402C` | `0xC3FA4030` |
| 16 | `0x17030` | `0x38` | eMIOS1 ch24 | `0xC3FA4320` | `0xC3FA4324` | `0xC3FA432C` | `0xC3FA4330` |

The raw 17-record decode is in `12_decode_timer_records.out`.

## Pin-mux closure

The application pad table header at `0x17374` has 149 records at `0x17380`. `FUN_0003F3E0` proves each four-byte record is:

```text
+0 pad number
+1 GPDO initial/control byte
+2 PCR value (u16 big-endian)
```

For the three sole eMIOS1 routes:

| eMIOS1 UC | sole pad route (`DS_spc560b64l7.pdf`, Table 6) | app record | app PCR | result |
|---:|---|---:|---:|---|
| ch16 | PG7 / pad103, AF1 | `0x1751C = 67 82 01 00` | `0x0100`, PA=AF0 | GPIO, not eMIOS1 |
| ch0 | PG14 / pad110, AF1 | `0x17538 = 6E 82 01 00` | `0x0100`, PA=AF0 | GPIO, not eMIOS1 |
| ch24 | PG1 / pad97, AF2 | `0x17504 = 61 81 01 00` | `0x0100`, PA=AF0 | GPIO, not eMIOS1 |

`FUN_0003F3E0` identifies PA as PCR bits 11:10 and writes these PCR values. Its only caller is `FUN_0003F3B6`; the two callers of that initializer both pass the same table `0x17374`. Thus the application init path does not later select AF1/AF2 for these pads.

Exact target data sheet used for sole-route/pad mapping:
`/home/gl/Projects/ford/BCM/Research/DS_spc560b64l7.pdf`
(STMicroelectronics SPC560B64L7 family data sheet). Local text extraction confirms each
of `E1UC[0]`, `E1UC[16]`, and `E1UC[24]` occurs exactly once in the functional-pin
table, at PG14/AF1, PG7/AF1, and PG1/AF2 respectively.

## State dependency and positive controls

A bounded resolved-call scan (depth <= 4) found zero paths from any resolved reader of the three target cells to the timer primitives:

```text
0x40002E3F readers: 374
0x40003CB1 readers: 10
0x40003C1E readers: 30
reader -> timer-primitive paths: 0
```

This negative is bounded, not the main proof. Its call-graph positive control (`APP_mcu_driver_init` -> timer primitive at the same depth) passes. Address/reference controls also pass for:

- ignition read `0xB7C0E -> 0x40002E3F`;
- RS set store `0xACDB0 -> 0x40003CB1`;
- RS set store `0xACDBE -> 0x40003C1E`.

The decisive evidence is the complete 17-record decode plus sole package-pad mux closure, not the bounded call-graph null.

## Paired/pulse and MC14013B check

There is no eMIOS1 SET/RESET pair or complementary short-event pair:

- logical 7 / eMIOS1 ch16 is one member of a six-channel initialization burst in `FUN_00043206`, called by CAN gateway initialization; the other five records are eMIOS0;
- logical 14 / eMIOS1 ch0 is armed with logical 3 / eMIOS0 ch8 at `0x40F4A/0x40F52` during MCU-driver initialization;
- logical 16 / eMIOS1 ch24 is armed alone at `0x60D70`;
- no two eMIOS1 channels form a paired set/clear sequence, and all three physical pin routes remain AF0 GPIO.

The MC14013B clue is therefore relevant to later output-path testing, but does not rescue eMIOS1. Per the ON Semiconductor MC14013B data sheet, asynchronous SET and RESET are active high: `S=1,R=0` sets Q; `S=0,R=1` resets Q; `S=R=0` retains/captures D on the positive clock edge; `S=R=1` drives both outputs high and is not a normal complementary state. A later fuel-pump candidate should therefore test either active-high S/R pulses or a D-plus-rising-clock sequence, not only a held level. This hardware clue is proven for the fuel-pump relay only, not the ignition relay.

MC14013B source: `https://www.onsemi.com/pdf/datasheet/mc14013b-d.pdf`.

## Safe hook disposition

- **Proven eMIOS1 ignition/RS candidate:** none.
- **Safe active-drive eMIOS1 hook:** none; do not remux GPIO pads merely to manufacture a timer output.
- **Instrumentation-only choke point:** `FUN_0003BEEC` remains the common logical-channel dispatcher, but it is not an active-drive candidate for this path.
- **Next work:** investigate PIT/STM or the indirect consumer of the RS pair as a separate path, preserving pulse/pair testing and an independent positive control.
