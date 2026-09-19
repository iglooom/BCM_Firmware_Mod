# pin141_ph12_pcm_ignition.md — firmware driver of BCM pin 141 (PH12 / PCR124)

**Operator finding (ground truth):** the PCM does **not** change its ignition behaviour from the
`Ignition_Status` CAN signal. The run/off control to the PCM is a **hardware wire** from the BCM:
**MCU pin 141 = PH12 = pad 124 = PCR124**. This supersedes the CAN-signal model in
`docs/pwpck_true_takeover.md` §3a — the real lever is this GPIO, not `0x17E`.

Image `JV6T-14C094-AD`, analysis project `ghidra_proj_fullflash/BCM_OwnerFlash` (`cflash.bin`).
Evidence: `work/pwpck-bcm/11_find_pad124.py`, `12_pad124_driver.py`, `13_pad124_trigger.py`.

---

## 1. SIUL register addresses for pad 124 (SPC560B, base `0xC3F90000`)

Table-driven pad HAL — **no pad register address appears as a literal in the image**; pads are
named by NUMBER. Addresses (formula cross-checked against known pads PI15/143 and PF12/92):

| reg | formula | pad 124 |
|---|---|---|
| PCR124 (config) | `0xC3F90040 + pad*2` | **`0xC3F90138`** |
| GPDO124 (output latch) | `0xC3F90600 + pad` | **`0xC3F9067C`** |
| GPDI124 (input) | `0xC3F90800 + pad` | **`0xC3F9087C`** |

These are for on-bench debugger/JTAG use only. Firmware never touches them by address (see §2).

---

## 2. The firmware driver of pin 141 — single, clean site ✅

Pad 124 is driven through the generic write HAL, and there is **exactly one** call in the whole
image that passes pad number `0x7C`:

```
FUN_00042f50(value)  @0x042F50 :  FUN_0003b4d2(0x7C, value);   // -> pad 124 = PH12 = pin 141
```

- `FUN_0003b4d2(pad, val)` is the sole GPDO write HAL (does `*(GPDO_base + pad) = val & 1`).
- **Control passed:** the same scan recovered the known-written pad `0x5A`, and the whole-image
  `e_li r3,0x7C → bl HAL` scan found no other site. So `FUN_00042f50` is the *unique* pin-141 driver.
- `FUN_00042f50(v)` is a 1-line wrapper: `FUN_0003b4d2(0x7C, v)`. Its `param_1` (the pin level) is
  the value written to the pad. **`param_1 != 0` → pin high; `0` → pin low.**

### How it is invoked (the actuator dispatcher)
The wrapper is not called inline; its pointer sits in an **output-actuator table** (`~0x00016A18`;
DATA ref to the wrapper at `0x016AD4`) walked by the dispatcher `FUN_000378da @0x0378DA`:

```c
// FUN_000378da(uint trigger_mask): for each table slot i,
//   if (slot.enable_bit && (trigger_mask & (1<<i)))  (*slot.fn)(0);
```
i.e. each actuator fires when its bit in `trigger_mask` is set. The dispatcher is invoked from two
(unswept) sites `0x0385E6`, `0x03864A`; the mask arg is computed, not a literal, so the exact
trigger bit for the pin-141 slot needs one more trace step (or a bench read of GPDO124 while
toggling the PCM-wakeup RAM flag). **Note** the wrapper passes a hard `0` as the value in the
dispatcher path (`(*slot.fn)(0)`) — so that path *de-asserts* the pin; the assert path is the
separate keep-alive/hold logic. This matches the shutdown model in
`docs/run_to_rs/force_mode_design.md` ★★★ (PCM-wakeup emitter `FUN_000B7C0A` clears the RAM flag
`0x40003D14/D15 b7` when `ign_code < 6`, and the pad fan-out drives the pin low).

### Relationship to the RAM shadow already mapped
`docs/output_pad_map.md` §4 mapped `0x40003D14`/`0x40003D16` bits → pads via `FUN_00041350`, but
pad `0x7C` is **not** in that fan-out — pin 141 is driven by the **actuator-table path**
(`FUN_00042f50`), a different mechanism than the D14/D16 bulk fan-out. That is why earlier
output scans (keyed on the D14/D16 fan-out) never surfaced it.

---

## 3. Where to intercept for "hold PCM ignition asserted while key-run drops"

Three candidate hook points, cheapest/safest first. All must be gated (magic word), default-OFF,
reversible, and simulated + bench-read before flashing (this drops main ignition on a running
engine — the class of change that stalled the engine twice before).

1. **The wrapper `FUN_00042f50 @0x042F54` (single site, cleanest).**
   Hook the `FUN_0003b4d2(0x7C, param_1)` call: when armed, **force `param_1 = 1`** so pin 141 can
   never be driven low. One 4-byte hook + tiny cave; covers *every* caller (dispatcher and the
   `0x037A16` computed-call) because they all funnel through this one wrapper. **Recommended.**
   ⚠ But the dispatcher path calls it with `0` to de-assert; forcing 1 here holds the PCM up
   unconditionally while armed — exactly the keep-alive we want, but confirm no other consumer of
   this wrapper exists (scan says only the table + `0x037A16`).

2. **The HAL `FUN_0003b4d2` gated on `pad==0x7C`** — one hook covering the write HAL, act only when
   `r3==0x7C`. More traffic through the hook (every pad write), but a single choke point; mirrors
   the acc-fix mailbox-gate style. Use only if (1) proves to have multiple wrapper entries.

3. **The RAM shadow upstream** (`FUN_000B7C0A` PCM-wakeup emitter, `0x40003D14/D15 b7`) — force the
   HOLD path so the shadow never clears; the fan-out/actuator then never drives the pin low. This
   is the "clean" software-level intercept (`pwpck_true_takeover.md` hook #2) but relies on the
   shadow→pin path being the *only* way the pin moves. §2 shows the actuator path reads a table
   slot, so verify the slot's value source is that shadow bit before trusting this level.

**Decision:** hook **(1)** — the dedicated wrapper — is the tightest and provably-complete lever
for pin 141. Combine with confirming (bench) that holding pin 141 high while `ign_code` drops keeps
the PCM powered with the engine running.

---

## 4. Next steps (before any cave)
1. **Resolve the trigger bit:** trace `FUN_000378da`'s `trigger_mask` at `0x0385E6`/`0x03864A`
   (unswept — follow with p-code / manual disasm) to learn which RAM bit gates the pin-141 slot, OR
   bench-read GPDO124 (`0xC3F9067C`) via debugger while toggling `0x40003D14 b7`, to confirm the
   shadow→pin binding directly.
2. **Bench dry-run (read-only):** engine running with the PCM patch active (`PwPck=8` genuine),
   watch pin 141 / GPDO124 and `0x40003D14 b7` across a button-off — confirm the pin is what drops.
3. Build hook (1) behind the magic gate; bench: arm → drop ignition (button off) → engine must keep
   running (PCM held by the pinned wire) with `PwPck=8`. Disarm + firmware cancel ready.

## 5. Verified facts
- pad 124 = PH12 = pin 141; PCR124 `0xC3F90138`, GPDO124 `0xC3F9067C` (formula validated vs PI15/PF12).
- Unique firmware driver: `FUN_00042f50 @0x042F50` → `FUN_0003b4d2(0x7C, value)` (control 0x5A passed;
  no other `0x7C` write site in the image).
- Invoked via actuator table (ptr @`0x016AD4`) walked by dispatcher `FUN_000378da @0x0378DA`; the
  dispatcher path passes value `0` (de-assert). Trigger bitmask source: one trace step remaining.
