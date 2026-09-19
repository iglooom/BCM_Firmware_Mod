# ignition_output_pin.md — SBL-vs-app SIUL diff isolates the ignition-relay pin

## Method
Custom SBL memory-reader (`work/sbl-upload/`, retargeted to peripheral space) dumped the live
SIUL block `0xC3F90040..0xC3F9087F` in the **bootloader/SBL context** — the state where the
ignition output is ACTIVE (operator's erase test: PBL-only boot => output high).
Capture: `backup_C3F90040_00000840_20260917T170950Z.bin` (2112 B).
App-running side: peek cannot read peripheral space (returns 0xEEEEEEEE), so the app pad state is
derived from the output shadow `0x40003D14` (read live = **0x08**) via the `FUN_00041350` fan map.

## SBL/high-state: 13 pads driven high (GPDO bit0=1, PCR=02xx = GPIO output)
`PA5 PA7 PB2 PC6 PC8 PD12 PD14 PD15 PE13 PG11 PI5 PJ0 PJ1`
Trio of interest (all PCR=0200, OBE=1, output, GPIO, GPDO=1): **PG11(0x6B), PI5(0x85), PJ1(0x91)**.

## App-running state (from 0x40003D14 = 0x08 and the fan map)
`FUN_00041350`: pad 0x85(PI5) <- D14 bit3 ; pad 0x91(PJ1) <- D14 bit6. D14=0x08 => b3=1, b6=0.
Pad 0x6B(PG11) has NO app writer at all (confirmed: no GPDO/PCR/GPDI ref in the app image).

| pad | SBL (relay active) | app-running | transition |
|---|---|---|---|
| PI5  (0x85) | HIGH | **HIGH** (D14 b3=1) | held |
| PJ1  (0x91) | HIGH | **LOW**  (D14 b6=0) | **HIGH→LOW at app boot** |
| PG11 (0x6B) | HIGH | **LOW**  (no writer, not driven) | **HIGH→LOW at app boot** |

## Conclusion
The ignition output correlates with the pads that **drop when the app boots**: **PJ1 (0x91)** and/or
**PG11 (0x6B)**. PI5 stays high in both states, so it is not the discriminator.
This matches the operator observation exactly: bootloader = both high = ignition active; app boots =
both pulled low = ignition off.

## Why prior asserts failed (reconciled)
- Single-pad GPDO pokes: the app re-drives its pads each tick from D14; PG11 is never driven by the
  app so a one-shot GPDO write to it did land — but the relay needs BOTH the correct pad set AND the
  pads configured exactly as the SBL leaves them (PCR=0200). The app may reconfigure PCRs via a bulk
  table (not per-pad), so app-context GPDO writes can hit a differently-muxed pad.
- Triple cave forced D14|=0x48 (PI5+PJ1) + GPDO PG11=1 and drove "a different relay" — so the naive
  trio is not exactly the ignition circuit, OR PCR state differed.
- UDS 2F: no IOControl DID maps to D14 b3/b6 or PG11 — not reachable that way.

## Next test (decisive, minimal)
Because PG11 is never touched by the app, the cleanest experiment is to hold **PG11 alone** exactly
as the SBL does — PCR=0x0200 (output, GPIO) AND GPDO=1 — from an app cave, refresh-proof, and see if
the ignition relay closes. If not, hold **PJ1 alone** likewise (force D14 b6=1 continuously). Test
each SINGLY (not combined) to isolate which pad is the relay. If PG11-alone works, the earlier "no
app writer" is exactly why nothing in the app ever turned it on.

Addresses:
- PG11: PCR `0xC3F90116`, GPDO `0xC3F9066B`
- PJ1 : PCR `0xC3F90162`, GPDO `0xC3F90691`, or shadow `0x40003D14` bit6
- SBL capture + decoder: `work/pwpck-bcm/70_decode_siul_sbl.py`
