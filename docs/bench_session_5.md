# Bench session 5 — output HAL, the 0x40001D82 flag byte, and two gated output pairs

**Unit: bench #1**, identity read not assumed (rule 32):
`F188 = JV6T-14C094-AD`, `F18C = 009640039386`, VIN `WF0AXXWPMAEL32600`, PBL V013.
Peek acceptance PASSED at session start (known-truth vs owner backup, out-of-range,
stock-path, self-referential).

Origin: the operator's UCDS lead (`fordf3k2:b10c0_b10a2`, DTC **B10C0 "Fuel pump power
supply"** cleared via BCM Direct Config `D134` Vehicle Mode + `5B17` Crash Status), and
his correction of my method:

> "I did not say the crash flag might be set. I pointed you at it because the code that
> powers the pump will certainly check that flag somewhere, so from the handlers that READ
> it you can find where the pump is switched on."

That reframing is what produced everything below. My first move had been to test whether
the flag was *set* — a state question, and the wrong one.

Observable discipline for this session: the operator measures **voltage on the pump
output**. The acoustic/relay-click channel is **withdrawn** at his instruction (earlier
clicks may have been room noise) and is used for nothing here.

---

## 1. The baseline reads (a)

| cell | value | meaning |
|---|---|---|
| `0x40001D82` bit 7 | **0** | 5B17 Crash Status = no crash |
| `0x40001D86` | `0x00` | D134 Vehicle Mode = Normal |
| `0x40003D14` / `D16` | `0x00` / `0x00` | all 12 mapped pad bits low |
| `0x40006415` | `0x00` | output gate **open** (bit 7 clear) |

So the documented B10C0 cause is **absent** on this unit — the crash latch is not what
withholds pump power here.

---

## 2. ⚠ `0x40001D82` is EIGHT INDEPENDENT FLAGS, not "the crash flag" (a)

This corrects a claim I made in `output_pad_map.md` §1, where I described all 83
references as crash-latch readers and used that to justify decompiling them.

Decompiling six of them (`466`) shows each owns a *different bit* of a shared flag byte:

| mask | bit | written by |
|---|---|---|
| `0x04` | 2 | `FUN_0008332E` |
| `0x08` | 3 | `FUN_000A2CD4` (set `\|8` / clear `&0xF7`) |
| `0x10` | 4 | `FUN_00086942`, `FUN_000865EA` |
| **`0x80`** | **7** | **`FUN_000B81A4` — the only crash-relevant writer** |

This is AGENTS.md rule 30 one level down: the rule warns that `disp(rX)` accesses may be
fields of a shared struct; here *bits of a shared byte* were mistaken for uses of one
flag. **The crash-relevant reader set is one function, not 44.**

### 2.1 Bit mapping PROVEN on hardware, not inferred (a)

`5B17`'s reader is `*param = (ushort)Ram40001D82 >> 0xF`. Whether that bit 15 is byte
`0x40001D82` bit 7 is an endianness question, so it was tested rather than reasoned:

| arm | byte | 5B17 response | value byte |
|---|---|---|---|
| A control (untouched) | `0x64` | `62 5B 17 00 …` | **00** |
| B bit 7 set | `0xE4` | `62 5B 17 01 …` | **01** |
| C restored | `0x64` | `62 5B 17 00 …` | **00** |

**Prediction confirmed**, with controls on both sides. The unit was left with the flag
clear (`0xE4 → 0x64`, verified by re-read and by the DID).

---

## 3. The output HAL is reachable, and 11 of 12 pad bits are NOT pokeable (a)

The pad HAL is table-driven, so address scans are void (`output_pad_map.md` §2). Driving
the 12 mapped pad bits (`460`, two runs, plus a third for the arm lost to a transient
timeout):

| result | count | detail |
|---|---|---|
| **DRIVEN** | **1** | `0x40003D14` b6 → pad `0x91`, held 12 s |
| INCONCLUSIVE | 11 | bit rewritten within 150 ms by a live driver |

The 11 nulls are the §15.5 trap: the signal layer re-derives those bytes every tick, so
those outputs were **never actually driven**. That is not evidence they are not the pump.

Pad `0x91` was held for 12 s: **operator measured no voltage on the pump feed.**

---

## 4. ★ The crash-flag readers expose a GATED ON/OFF OUTPUT PAIR (a)

`464`. `FUN_000B7A56` reads the crash flag **and** writes `0x40003D14/D15` in one body,
matched by `FUN_000B7B40`:

```c
ON  (FUN_000B7B40):  D15 |= 0x80;  if (DAT_40006415 >= 0) D14 |= 0x80;
OFF (FUN_000B7A56):  D15 &= 0x7F;  if (DAT_40006415 >= 0) D14 &= 0x7F;
```

**Bit 7 was outside my entire sweep** — `454` bound pads only for D14 bits 0,1,2,3,6, so
the 460 table never contained it. I was driving the wrong twelve bits.

Behaviour on the bench is unlike every mapped pad bit:

- gate `DAT_40006415 = 0x00` → open;
- both bits **HOLD** when poked (11 of 12 pad bits do not);
- the firmware **clears them itself after ~12 s** — a timed consumer, not a dead cell.

**Operator measured no voltage during that window either.**

### 4.1 A second pair with the same shape — `FUN_000B81A4` (b)

The one genuine crash-flag writer contains the *same idiom* on different cells:

```c
DAT_40003D10 &= 0x7F;                       // or |= 0x80 in the ON arm
if (DAT_40006413 >= 0) DAT_40003D0F &= 0x7F;   // note: 6413, not 6415
```

So the image has **at least two `(gate, output-pair)` tuples** of identical structure:

| tuple | gate | output cells |
|---|---|---|
| A | `0x40006415` | `0x40003D14` / `0x40003D15` bit 7 |
| B | `0x40006413` | `0x40003D0F` / `0x40003D10` bit 7 |

`0x40003D0F` bit 4 is already known to drive pad `0x43` (`454`), so this cell block is
definitely output-side. **Tuple B is untested** and is the obvious next bench arm.

`FUN_000B81A4` also runs a state machine over `*(unaff_r27+4)` values 0/2/4/5/6 that
selects which pair to drive — consistent with a multi-position power/accessory mode, and
with the operator's statement that pump power follows PCM-power logic rather than
remote start.

## 4.2 ★ The crash flag GATES the output both ways — `FUN_000B8638` / `FUN_000B888C` (a)

`467`, the functions I had not yet read. Both open by branching on the crash flag:

```c
sVar3 = Ram40001D82;
if (sVar3 < 0) {                 // CRASH SET -> SHUT DOWN
    *outA &= 0x7F;
    if (gate >= 0) *outB &= 0x7F;
    state = 4;
} else {                         // NO CRASH -> permitted to turn ON
    ... preconditions ...
    *outA |= 0x80;
    if (gate >= 0) *outB |= 0x80;
    state = 1;
    *(base+0x1C) = DAT_400054B8 * 500;   // timer, 500 ms units
    *(base+0x14) = DAT_400054B9 * 0x32;  // timer,  50 ms units
}
```

This is the operator's hypothesis realised exactly: a **power-control state machine with
crash shutdown, calibrated timers and two gated outputs** — the shape of "the BCM powers
the module for a bounded window". The crash flag is consulted *first*, which is precisely
why its readers were the right way in.

### 4.3 Why the bench shows no voltage — measured, not assumed (a)

The ON path's preconditions, read live at rest:

| cell | required | **measured** | verdict |
|---|---|---|---|
| `DAT_40003BA9` | `!= 0` | **`0x00`** | **REFUSES** |
| `DAT_400099B4` | `== 1` (alt route) | **`0x00`** | **REFUSES** |
| `DAT_400099B2` | `== 0` | `0x00` | ok |
| `DAT_40003BAA` | `!= 3`, `!= 4` | `0x00` | ok |
| gates `0x40006413` / `0x40006415` | bit7 clear | `0x00` / `0x00` | open |

**Both routes into the ON arm are blocked by cells that are zero at rest.** That explains
the null far better than "wrong bit": the state machine re-evaluates every tick and drives
the forced bits back down — which is exactly the tuple-A behaviour (self-cleared after
~12 s). Forcing an output downstream of a refusing state machine cannot hold.

### 4.4 A timer cross-check, and a refuted guess of mine (a)

I speculated that `DAT_400054B8 * 500` might encode the unresolved 21.60 s PCM-power
window (`vehicle_session_1.md` §15.11/§15.12). **Measured: `0x400054B8 = 40` → 20000 ms.**

So the 21.6 s guess is **refuted** — stated plainly rather than bent to fit. But the value
is not noise: 20.00 s independently matches the "top dwell" that §15.10 derived from the
NVM calibration block at flash `0x000120F4` (`0x40001E64 = 20`, ×1000). Two unrelated code
paths, the same 20.00 s constant. `0x400054B9 = 16` → 800 ms.

### 4.5 Attempt to satisfy the preconditions — REFUSED BY THE CELLS (a)

The right experiment is not to force the output bits but to satisfy the refusing
preconditions and let the state machine turn the output on *itself*. Attempted:

```
write DAT_40003BA9 = 1, DAT_400099B4 = 1   ->  both read back 0x00
outputs D0F/D10/D14/D15 unchanged for 9 s
```

**The precondition cells themselves refuse writes.** With a passing acceptance control
(scratch `0x40011020` took a write in the same session, same service), this is a real
property of those cells — they are driven every tick, i.e. *derived state, not settable
inputs*. The arm is therefore INCONCLUSIVE for the pump question, and it is not evidence
that satisfying the preconditions would fail.

⇒ To exercise this path the inputs those cells are derived *from* must be found, or the
test must move to a vehicle where they take their natural values. A cave that writes them
downstream of their driver would also work, which is the `rke-lock` structural trick.

---

## 5. Bench negatives, stated honestly

Neither driven output produced pump voltage. That is a **bench** negative, not a vehicle
one, and the fixture limits are documented rather than assumed:

- **ignition cannot be turned on at this bench** (`bench_session_1.md` §2,
  operator-confirmed). If pump power requires ignition/run, no poke can substitute.
- no PCM present, so nothing consumes or answers the power request;
- the pump module itself is absent, so a "power the FPDM" output has no load.

⇒ Recorded as: *on this fixture, driving these bits produced no measurable pump voltage.*
Not as: *these bits are not the pump output.*

---

## 6. Instrument defects found this session (all mine, all caught before reporting)

Recorded so they are not repeated; four of six would have produced a false finding.

1. **`candump -T <ms>` is an IDLE timeout.** On a bus that goes quiet it never arms and
   the call blocks forever. Two hangs came from this. Use an external `timeout` or a
   background child.
2. **Blocking on capture inside the process holding the UDS session** let the session time
   out, so the next poke failed with `no response to DID 0xDE4C`. That looked like a
   firmware refusal and was a harness bug. Keep-alive polling now runs during capture.
3. **⚠ `candump -t z` column indexing.** Output is `(ts) iface ID [len] data`, so the CAN
   ID is field **2**. My parser used field 1, read `can0` as the ID, collapsed every frame
   into one bucket and printed **"BUS CHANGED — bit 7 has a CAN-visible effect."** Void.
4. **⚠ Free-running IDs are not evidence.** After fixing (3) the diff *still* said BUS
   CHANGED, on `3B4/400/405/40A`. A **null-vs-null control** (two windows, no stimulus)
   flagged exactly those four as varying between any two windows. Corrected verdict:
   **no bus change attributable to bit 7.** Without that control this session would have
   reported a discovery that does not exist.
5. **`%08b` is not a Python format**, so a passive-watch loop threw on every sample and
   declared "stable at rest" from the single sample that escaped. Fixed to `format(v,"08b")`;
   the cell is genuinely stable (19 clean samples).
6. **`pkill -f <script>` killed its own shell**, and a blanket `pkill candump` would have
   killed the operator's unrelated capture. Kill by PID, verified against `ps` first.

---

## 8. ⚠ THE BENCH UNIT'S RS CONFIG DIFFERS FROM THE CAR — operator's warning, confirmed (a)

The operator cautioned that the bench BCM may not be configured for remote start. That is
**not** a hypothetical: the RS calibration block differs between the bench unit's live RAM
and the owner car's flash default.

Block: RAM `0x40001E60`+0x20, copied at startup from flash `0x000120F4` by `FUN_000503CC`
(NVM descriptor record #13, `vehicle_session_1.md` §15.10).

| offset | flash default (owner car) | bench RAM | note |
|---|---|---|---|
| `+0x00` | **`0xC0`** | **`0xC1`** | **bit 0 set on the bench, clear on the car** |
| `+0x0D` | `0x75` | `0x79` | halfword `+0x0C` = 2165 vs 2169 (×10 → 21.65 s / 21.69 s) |
| all others | identical | identical | 20.00 s, 0.50 s, 2.00 s, 2.01 s dwells all match |

This matters because the RS code reads this very word as a configuration gate:

- `FUN_000AD298` tests `DAT_40001E60._0_2_ < 0`, i.e. the MSB of halfword `+0x00`.
  Bench halfword is `0xC103`, MSB set, so that branch takes the "configured" path here.
- §3's `T: 2 → 1` transition requires **bit 30** of the 32-bit word. Bench word is
  `0xC103003C` → bit 30 = 1.

So on both of those specific tests the bench happens to agree with the car. **But the
config words are demonstrably not identical**, and `+0x00` bit 0 is an unidentified flag
that differs. Consequences to respect:

1. **Any bench null on an RS path is suspect until the differing config bits are
   identified.** The §4.3 precondition refusals (`DAT_40003BA9 = 0`, `DAT_400099B4 = 0`)
   could be state-driven *or* config-driven; this session cannot tell them apart.
2. **Do not port bench-measured RS behaviour to the car without re-reading this block on
   the car.** The same applies in reverse.
3. The two units are also different hardware: `bench_session_4.md` records bench #2 as a
   different part number entirely, and bench #1 is a peek-flashed unit whose calibration
   history is not guaranteed to match the owner car.

**Cheap check before any further RS bench work:** read `0x40001E60`+0x20 on the car and
diff against both the flash default and the bench RAM. Three-way agreement on the bits
that matter is what licenses using the bench for this feature at all.

---

## 9. Next steps

1. **Test tuple B** (`0x40006413` gate, `0x40003D0F`/`0x3D10` bit 7) exactly as tuple A
   was tested — same baseline/hold/restore/null-control discipline.
2. **Find what the pad numbers physically are.** 33 pads are mapped to RAM bits, but not
   to connector pins. `BCM_CAN_Pins` is empty. Without a pin map the operator cannot know
   where to probe, and "no voltage" stays ambiguous. This is now the limiting factor.
3. **Identify `*(unaff_r27+4)`** — the mode selector in `FUN_000B81A4`. If it is the
   power-mode enum, driving it may be what actually enables the pump-power arm.
4. Re-run any pump test **on the vehicle**, where ignition, PCM and load all exist.
