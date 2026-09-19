# BCM output map — route to the fuel-pump power output

**Status: static map derived, all controls passed. No bench verification performed.**

Origin: an operator observation plus the UCDS wiki (`fordf3k2:b10c0_b10a2`), where DTC
**B10C0 "Fuel pump power supply"** is a **BCM** code, cleared through BCM Direct Config
with two DIDs: `D134` Vehicle Mode → Normal and `5B17` Crash Status → No.

Operator clarification that sets the frame (and overrides my initial remote-start
framing): **the pump is not tied exclusively to remote start** — power is supplied with
no ignition and no remote start, by its own logic related to PCM power.

Bench observable: **voltage on the pump output, measured by the operator.**
⚠ The acoustic channel (relay clicks) is **withdrawn** at the operator's instruction —
the clicks recorded earlier may have been room noise. No conclusion below rests on audio.

---

## 1. The crash latch: both DIDs found in our image (a)

`work/rs-trigger/logs/451_crash_dids.out`, project `BCM_OwnerFlash`:

| DID | name (UCDS) | reader | cell |
|---|---|---|---|
| `D134` | Vehicle Mode | `APP_did_did_D134_read` @ `0x0E1642` | **`0x40001D86`** (byte) |
| `5B17` | Crash Status | `APP_did_did_5B17_read` @ `0x0E09BA` | **`0x40001D82` bit 15** |

Both are fields of **the same `0x40001D80` struct** as `APP_power_mode` (`+0x5`), see
`remote_start.md` §4. So `+0x2` = crash status, `+0x6` = vehicle mode.

`452_crash_latch_refs.py` (control+: `APP_power_mode` yields 205 references; control−: an
unrelated cell yields 0 — the instrument discriminates):

- `0x40001D86` — 11 direct references, with a writer at `0x0659CE`;
- `0x40001D82` — 83 direct references, clustered around `0x0B7Fxx–0x0B92xx`.

> ⚠ **ARM 2 of that script (the raw struct-offset sweep) is VOID — do not cite it.**
> It reported 1626 / 3514 "field accesses", with the control field `+0x05` getting 1543 —
> absurd numbers for a single struct. The cause is a defect in my code: it matches any
> instruction containing `,0x2(` or `,0x6(`, **with any base register**, not only one
> pointing at `0x40001D80`. So it counted every struct in the image. The "67 in ROI" and
> "182 in ROI" figures are noise, not evidence that the crash latch participates in RS
> code.
>
> This is the mirror image of the trap in AGENTS.md §8 ("if every access is `disp(rX)`,
> test whether the apparent global is a field in a common structure"): I assumed the
> displacement identified the struct. A correct filter requires base-register tracking —
> which ARM 1 does, via the reference manager.
>
> **No conclusion in this document rests on ARM 2:** the DID→cell bindings come from the
> decompiles (`451`), and struct membership comes from the existing 205-reference analysis
> in `remote_start.md` §4.

---

## 2. Why earlier output scans failed

The pad HAL in this firmware is **table-driven** (`interior_button_gpio_trace.md`): pad
numbers and PCR values live in data, and addresses are computed as `&SIUL_PCR_PA0 + pad`.
**No pad register address exists anywhere in the image**, so any address-based scan
returns empty — which is exactly what sank sa-0's arm controls (`410`, `412`, `415`).

The correct entry point is the generic HAL functions:

```
FUN_0003B4AE(pad)          -- pad READ   (86 references)
FUN_0003B4D2(pad, value)   -- pad WRITE  (35 references)
```

---

## 3. Full output map (a) — control PASSED

`453_output_pad_map.py`. **Control (rule 9):** all 7 pads that the decompile of
`FUN_00041350` in log `412` proves are written (`0x09,0x24,0x25,0x2C,0x3C,0x43,0x5A`) were
recovered by the script — 7/7.

**33 output pads**, 34 of 35 sites resolved; the single "hole" is `FUN_00042FA4`, where
the pad number is computed by a call.

## 4. Pad ← RAM bit binding (a) — control PASSED

`454_pad_source_bind.py`. **Control:** 4/4 known pairs from log `412` reproduced exactly
(`pad 0x09 ← 0x40003D16 b5`, `0x24 ← b1`, `0x2C ← 0x40003D14 b0`, `0x5A ← b7`).

| cell | bits → pads |
|---|---|
| **`0x40003D14`** | b0→`0x2C`, b1→`0x8A`, b2→`0x84`, b3→`0x85`, b6→`0x91` |
| **`0x40003D16`** | b0→`0x7E`, b1→`0x24`, b3→`0x62`, b4→`0x94`, b5→`0x09`, b6→`0x89`, b7→`0x5A` |
| `0x40003D0F` | b4→`0x43` |
| `0x40003D11` | b4→`0x86` |
| `0x40003B88` | b10→`0x25` |

**Falsifiable check of the nominated "relay" cells (rule 11):**

| cell | source of nomination | reaches a pad? |
|---|---|---|
| `0x40003C1E` b3 | §15.4, leading fuel-pump-relay candidate | **NO** |
| `0x40003C26` b7 | §15.4, alternate | **NO** |
| `0x40003CB1` | stage 3, ignition | **NO** |
| **`0x40003D14`** | §15.6, written via escaped pointers; **moved in a real fob start** (`08000000 → 88800000`) | **YES — 5 pads** |

This is an independent convergence: the only cell that both reaches physical outputs and
actually changed during a genuine remote start is `0x40003D14`.

⚠ But this does **not** prove that `0x40003C1E` b3 does not drive a relay: it may run
through another path (SPI expander, `FUN_00042FA4`). The correct statement is "does not go
through the pad HAL", not "is not a relay".

## 5. Driver structure (a)

`457` (control passed) and `458`: every pad bit has exactly one writer of the form

```c
void set_out_N(byte v) { DAT_40003D14 = (v & 1) << N | DAT_40003D14 & ~(1<<N); }
```

and `FUN_00041350` fans the bytes `0x40003D14`/`0x3D16` out to the pads on every tick.
**Consequence, important for the bench: writing those bytes is sufficient — nothing needs
to be called.**

> **Base-register audit (`461`), prompted by the §1 defect.** Since `457` used the same
> displacement-matching technique that made `452` ARM 2 void, it was re-audited rather than
> assumed sound. It is valid, for a structural reason: `0x3D14`/`0x3D16` are 16-bit
> displacements against a `0x40000000` base, i.e. effectively full addresses, so they
> cannot collide the way `0x2`/`0x6` do. Corroboration: site counts are plausible (10–20
> per cell, versus 1626/3514), base registers are consistent (`r6` in 18/20 and 10/10),
> and Ghidra's decompiler independently names these accesses `DAT_40003D16`.

### 5.1 ⚠ A negative result, and my error in framing the question

`456` asked "which setter is called from the remote-start region" and got a clean negative
with a passing control (**0 of 19**). The answer is correct, but **the question was
wrong**: per the operator's clarification the pump is not tied to RS. The error was mine,
the instrument was sound — the chosen ROI was not. Recorded rather than deleted.

`459` then showed **0 callers for all 11 setters** with a passing control
(`FUN_00041350` → 3 callers). So the bits are not set through these wrappers but by direct
RMW from the signal layer — which `457` showed for bit 7 of `0x40003D14`
(`APP_signal_substitution_run` and neighbours).

---

## 6. Bench test — `460_bench_output_sweep.py`

Drives the 12 "bit → pad" bindings one at a time while the operator measures voltage on
the pump output.

```bash
cd /home/gl/Projects/ford/BCM/Research && . .venv/bin/activate
python3 work/rs-trigger/460_bench_output_sweep.py --iface can0
python3 work/rs-trigger/460_bench_output_sweep.py --iface can0 --only 0x40003D14:0
```

Built-in guards against mistakes this project has already paid for:

- **instrument liveness control** (`assert_live`) before any conclusion;
- **phase 0 — baseline before the stimulus**: if a bit is already set at rest, the arm is
  marked `INCONCLUSIVE` rather than "it worked" (the §15.8 trap — six "blockers" last
  session were already satisfied at rest);
- **read-back**: if the bit does not hold, a live driver is rewriting it (§15.5), and that
  is `INCONCLUSIVE`, **not** a negative result;
- **restore of the original byte** between arms, and a **repeat baseline** at the end.

⚠ An API error found while building this, recorded so it is not repeated:
`peeklib.read()` has the signature `read(addr, timeout=0.6)` and **always** returns 4
bytes — a call of `read(addr, 1)` would silently set a 1 s timeout, not a length of 1.
`readb()` is used instead.

---

## 7. What this gives the run-lock task

Directly, not much: the pump is not on the RS session path. Indirectly, quite a lot:

1. a **complete map of the BCM's physical outputs** and a way to drive any of them from
   the bus, useful for any future feature;
2. `0x40003D14` is linked both to a real fob start and to five physical outputs — the best
   available candidate for "what the BCM actually switches on during a start";
3. the crash latch (`0x40001D82` b15 / `0x40001D86`) is a plausible blocker of pump power:
   if it is tripped, no correct RS sequence would ever bring the pump to life.
   **One bench read settles it**, and it should be done before any conclusion about "why
   it does not start".
