# tpms-raw-ms — transmit RAW (pre-barometric-compensation) TPMS data on MS-CAN `0x281`

**Status:** ✅ **on-vehicle proven.** Flashed in the combined image; the BCM boots with no
integrity or safe-mode fault and MS-CAN `0x281` carries live raw TPMS data.
All 25 static checks pass.

**Artifact**

```
VBF        : work/tpms-raw-ms/JV6T-14C094-AD_tpms-raw-ms.VBF
sha256       57973fec2626501c525701e5a25d5e93c9ae9b3878dae8db737ed43a0521e1d6
base OEM   : JV6T-14C094-AD.VBF
file_crc32 : 0xBF5E277C ; internal sum8 0x7572 -> 0xD5A9
```

Version-agnostic porting method: `../AGENTS.md`. Same TX-mailbox injection technique as the
shipped `acc-fix` / `rke-lock` / `bscurrent-ms` mods.

---

## 1. Problem

The BCM already transmits tyre pressures on MS-CAN `0x340`, but those are
**barometrically compensated** and quantised to **whole psi**. The far richer data the sensors
actually send — raw absolute pressure at 1/20 psi and sensor temperature — is reachable only
over UDS DIDs `FD30`..`FD33`, one request per corner. This mod puts the raw values on the bus
continuously.

## 2. Where the raw values live (the finding)

The RF decoder writes each sensor telegram into a staging struct at `0x400028C0`:

| field | address | meaning |
|---|---|---|
| struct+0x195 | `0x40002A55` | status byte |
| struct+0x198 | `0x40002A58` | **RAW pressure u16 — pre-compensation** |
| struct+0x19A | `0x40002A5A` | **RAW temperature u8 — never compensated** |
| struct+0x19C | `0x40002A5C` | compensated pressure u16 |
| struct+0x39A | `0x40002C5A` | barometric reference (= DID `0329`) |

Compensation is `FUN_000d1ac8` @ `0x0D1AC8` (listing `0x0D1B46..0x0D1B8A`) — a single subtraction:

```c
raw16 = sensor_count * k + offset;            /* -> struct+0x198  RAW   */
if (*(u8*)0x40005838 == 1) {
    comp = raw16 - baro_ref + 0x122;          /* 0x122 = 290 = 14.5 psi @ 1/20 psi */
    if (comp < 0) comp = 0; else if (comp > raw16) comp = raw16;
} else comp = raw16;                          /* -> struct+0x19C  COMPENSATED */
```

`FUN_000d1bc6` / `FUN_000d1cae` then commit the staging struct into the persistent per-corner
banks. **Corner index order is 0=LF 1=RF 2=RR 3=LR**, proven by which DID reader passes which
index (`FD30`→0, `FD31`→1, `FD33`→2, `FD32`→3 — note FD32/FD33 are crossed).

| bank | base (+stride) | setter / getter |
|---|---|---|
| **RAW pressure** | `0x40002CAA` (+2) | `FUN_000CD4EE` / `FUN_000CD53C` |
| **RAW temperature** | `0x40002CBC` (+1) | `FUN_000CE13E` / `FUN_000CE18C` |
| **sensor status** | `0x400027E2` (+1) | — / read by `FUN_000d1844`, `3` = Fault |
| compensated | `0x40002C96` (+2) | `FUN_000CB988` / `FUN_000CB9D6` |

This is exactly the DID split: `FD30`..`FD33` read the RAW banks; DIDs `2813`..`2816` and
MS-CAN `0x340` read the compensated bank (`FUN_000caf62` copies it out, `FUN_000caf18` does
`comp / 20` into the `0x340` mirror `0x40002F83..88`). That `/20` is why `0x340` is whole-psi.

## 3. Carrier frame — MS-CAN `0x281`

| | value |
|---|---|
| net / mailbox | CAN1 MS, **MB24** (filter-list pos 24 **and** descriptor `+0x1A` = 24, two independent derivations agree) |
| **MB_CS** | **`0xFFFC4200`** — payload d0..d7 at `0xFFFC4208..0F` |
| frame image | `0x40000D25`, **present_mask `0xE0`** |
| cycle | 200 ms, `FixedPeriodic` |

Why `0x281` is safe to take entirely:

* **No database row.** `0x281` has *zero* rows in the MS-CAN CSV (vs 29 for `0x280`) — no
  documented signal, no documented consumer.
* **Structurally unbacked.** `present_mask 0xE0` means only d5/d6/d7 have a frame-image byte;
  **d0..d4 have no storage at all**, so no descriptor can ever populate them. The reference scan
  that proves this is **positive-controlled**: the backed bytes *do* get referenced (d5: 10 refs,
  d7: 2 refs), so a null on d0..d4 is a real negative, not a dead instrument.
* **Constant on the wire.** `0000000000000000` in every capture, at a steady 200 ms.
* `0x280`'s two free bytes are already taken by `bscurrent-ms`; `0x3A0` was rejected by that
  mod as safety-relevant (ignition switch position, four consumers).

We inject at the **mailbox** (after the packer's image→MB copy), so d5..d7 are overwritten too
even though they are backed — which is what lets the whole frame be used.

## 4. Wire format

```
d0 = LF pressure    d1 = RF pressure    d2 = RR pressure    d3 = LR pressure   (kPa, u8)
d4 = LF temperature d5 = RF temperature d6 = RR temperature d7 = LR temperature (degC, s8)
```

* pressure `0` = invalid / no data / sensor fault
* temperature `0x80` (−128) = invalid / no data / sensor fault

Decoder:

```python
press_kPa = d[i]                                   # 0 = invalid
t = d[4 + i]
temp_C = t - 256 if t > 127 else t                 # -128 = invalid
```

Scaling, both derived from the firmware:

* **pressure** — bank is 1/20 psi absolute, so `kPa = raw * 0.344738`, implemented as
  `(raw * 2825) >> 13` (= ×0.3448486, **+0.03 %**, worst observed error **0.74 kPa**), clamped
  to 255.
* **temperature** — the `FD30`..`FD33` readers emit `raw − 0x10` clamped to `0..0xA5`; a 0..165
  span with Ford's −40 °C offset is exactly the −40..+125 °C sensor range, so
  `degC = (raw − 0x10) − 40`. Out-of-clamp ⇒ invalid.

**Ground-truth anchor** (real DID payloads from this car, asserted in the verifier):

| DID | captured | decodes to | cave emits |
|---|---|---|---|
| `FD30` LF | `…3C46026C…` | 31.0 psi, 20 °C | **213 kPa, 20 °C** |
| `FD31` RF | `…3C46026C…` | 31.0 psi, 20 °C | **213 kPa, 20 °C** |
| `FD33` RR | `…3C460262…` | 30.5 psi, 20 °C | **210 kPa, 20 °C** |

## 5. The mod — two packer hooks, two caves

Both generic FlexCAN TX packers are hooked, because either can pack a given mailbox:

| Packer | Role | Hook | displaced OEM | mbreg | Cave |
|---|---|---|---|---|---|
| `FUN_000fc218` | single-frame TX | `0xFC2C2` → `e_b 0x118800` | `5C EA 00 00` (`e_sth r7,0x0(r10)`) | **r10** | `0x118800` (544 B) |
| `FUN_000fc2f6` | periodic walker | `0xFC440` → `e_b 0x118C00` | `00 E7 B0 7D` (`se_extzh r7` + `se_sth r7,0x0(r29)`) | **r29** | `0x118C00` (544 B) |

Caves sit in the app-block `0xFF` padding (run `0x1170F3..0x13FFFE`), inside the internal-`sum8`
range, and are clear of every other mod: `acc-fix`/`rke-lock` (`0x117100`/`0x117400`),
`bscurrent-ms` (`0x118000`/`0x118200`), `pwpck`/`pwmde` (`0x11A400`/`0x11A500`).

**No scratch RAM.** The cave is stateless — unlike `acc-fix` there is no press latch to hold,
because every value is read from the live banks at pack time.

Per corner the cave does: status `== 3` → invalid; raw pressure `== 0` → invalid;
`(raw*2825)>>13` clamped to 255; temperature `−0x10`, clamp `>0xA5` → invalid, then `−40`.

> ⚠ `e_mulli` **does not exist** in VLE — the Ghidra assembler rejects it. The multiply is
> `e_li r6,0xB09` + `se_mullw r5,r6`. See `probe_mnemonics.py` for the accepted-form probe
> (28/34 candidates accepted); never guess an encoding.

## 6. Files

| File | Purpose |
|---|---|
| `00_recon.py` | Re-derive carrier mailbox/CS/present_mask + RAM banks from the image alone |
| `probe_mnemonics.py` | Which VLE mnemonic forms this assembler accepts |
| `01_build_caves.py` | Assemble + round-trip both caves and hook branches |
| `patch_blobs.json` | Generated blobs, addresses and scaling constants |
| `02_build_vbf.py` | Patch APP VBF with byte guards, repair sum8 → CRC16 → CRC32 |
| `03_verify.py` | 25 checks: CRCs, sum8, OEM diff, re-disassembly, behaviour |
| `04_annotate_ghidra.py` | Label caves/hooks/banks, verify persistence |

## 7. Verification status

All 25 static checks pass (`03_verify.py`):

* container: block count, every block CRC16, file CRC32, app-block length unchanged
* internal sum8 recomputed and high half still `0xFFFF`
* OEM diff ⊆ {hooks, caves, sum8} — **no unexpected byte changed**, no other block touched
* both caves re-disassemble **544/544 bytes** from the *rebuilt VBF*, hooks branch to their
  caves, displaced OEM bytes replayed, returns land on `0xFC2C6` / `0xFC444`
* behaviour: monotonic, clamps, invalid-state handling, <1 kPa error, and the three captured
  ground-truth samples above

## 8. On-vehicle validation — ✅ confirmed

Flashed and confirmed working on the car:

1. ✅ BCM boots with no safe-mode / integrity fault.
2. ✅ `candump can1,281:7FF` shows live changing data at 200 ms instead of all-zero.
3. ✅ Values agree with DIDs `FD30`..`FD33` read at the same moment.

Consumer-side decode contract for the IPC (or any other listener):
`/home/gl/Projects/ford/IPC/RE/config/IPC_MSCAN_TPMS_RAW.md`.

Still worth doing opportunistically — the control that proves these are genuinely
**pre**-compensation rather than merely a different scaling of `0x340`: after a large
altitude or weather-driven barometric change, `0x340` must move while `0x281`'s raw
pressure stays put. Until that is observed, "pre-compensation" rests on the firmware
trace (`FUN_000d1ac8`, separate raw/compensated banks) rather than on a measurement.
