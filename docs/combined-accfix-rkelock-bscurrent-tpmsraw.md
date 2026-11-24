# combined-accfix-rkelock-bscurrent-tpmsraw — four mods in one cave pair

**Status:** ✅ **on-vehicle proven.** Flashed; BCM boots clean and all four features
confirmed working on the car. All static checks pass.

```
VBF        : work/combined-accfix-rkelock-bscurrent-tpmsraw/
             JV6T-14C094-AD_combined-accfix-rkelock-bscurrent-tpmsraw.VBF
sha256       c47b962d9facc95ad9a9e95e4915cb272167fbcbe34f521603ede1081a0845e1
base OEM   : JV6T-14C094-AD.VBF
file_crc32 : 0x6D08BDA1 ; internal sum8 0x7572 -> 0xD36A
```

Supersedes `combined-accfix-rkelock-bscurrent` by adding `tpms-raw-ms`
(see `tpms-raw-ms.md` for the TPMS reverse-engineering and wire format).

## Why one cave pair

All four mods hook the **same two** generic FlexCAN TX packers (`0xFC2C2`
single-frame, `0xFC440` periodic walker), so they cannot coexist as separate
hooks — only one branch can own each site. The bodies are chained behind one
hook pair and dispatched on the mailbox CS address:

```
accfix_body   mbreg == 0xFFFC0080  HS  CAN0 MB0  = 0x030   -> else RKE
rke_body      mbreg == 0xFFFC4090  MS  CAN1 MB1  = 0x3A    -> else BSC
bsc_body      mbreg == 0xFFFC00A0  HS  CAN0 MB2  = 0x150   capture
              mbreg == 0xFFFC41F0  MS  CAN1 MB23 = 0x280   emit
tpms_body     mbreg == 0xFFFC4200  MS  CAN1 MB24 = 0x281   emit   <-- new
<restore r0/r3/r4> <replay displaced OEM> <return>
```

**Caves moved** to fit the larger chained body: `0x119000` / `0x119800`,
1198 bytes each (was `0x117100` / `0x117400` at 654 B). Both sit in the
app-block `0xFF` run (`0x1170F3..0x13FFE0`, 167 661 B) inside the sum8 range,
and clear of `pwpck`/`pwmde` (`0x11A400`/`0x11A500`).

## Scratch map

```
0x40011000  acc-fix   RES+/Set+ press latch
0x40011001  rke-lock  press latch
0x40011002  rke-lock  re-strobe suppress counter
0x40011010  bscurrent packed d0 (UB<<7 | value hi)
0x40011011  bscurrent packed d1 (value lo)
            tpms-raw-ms is STATELESS -- no scratch byte at all
```

5 bytes, no collisions, all inside the proven zero-ref band
(`0x40010501..0x40013FA0`).

## Register budget — the one real integration hazard

The shared tail restores **only r0, r3, r4**. `bsc_body` was written to respect
that (it stages the UB merge through its own scratch byte rather than taking a
fourth register).

`tpms_body` genuinely needs two more temps (r5 = pressure value, r6 =
multiplier / temperature), so it **saves and restores r5/r6 itself** inside its
own gate, leaving the shared tail untouched. The verifier asserts the stack
frame balances exactly (2 push / 2 pop per cave) and that both registers are
saved and reloaded.

## Verification — all pass (`03_verify.py`)

| Check | Result |
|---|---|
| block CRC16 ×2, file CRC32, internal sum8 | OK |
| **X1** 5 distinct gates, each selects exactly one body | PASS |
| **X1** non-gated mailboxes reach no body, pass through untouched | PASS |
| **X2** scratch non-overlap, inside the zero-ref band | PASS |
| **X3a** acc-fix Resume/Set+, mid-press latch hold, release re-arm | PASS |
| **X3b** rke-lock one strobe/press, re-strobe suppressed, inert ign-off, window expires | PASS |
| **X3c** bscurrent mirror over **1128 real captured frames**, 52 distinct values (−189.12..56.06 A), **0 mismatches**, while the acc-fix and rke gates are exercised | PASS |
| **X3d** tpms conversion (worst **0.95 kPa**), clamps, invalid states, **3 captured ground-truth samples** | PASS |
| **X3/X3d** no cross-feature state interference; tpms disturbs nothing | PASS |
| **X4** acc-fix + rke-lock source reproduces the proven build EXACTLY | PASS |
| **X5** register discipline + balanced r5/r6 save/restore | PASS |
| hooks branch to caves, OEM replayed, correct returns | PASS |
| OEM diff = exactly 6 clusters (crc32, 2 hooks, 2 caves, sum8), 2372 B | PASS |

### X4 is the check that matters most

`acc-fix` and `rke-lock` are **on-vehicle-proven**; the combination must not
silently alter them. Because the caves moved, the blobs *cannot* be
byte-identical — every internal branch target is relocated, so a byte compare
would be a false failure. Instead the verifier recovers the proven build's
**source** from `git show c2eec39^:work/rke-lock/build_caves.py`, applies only
the sanctioned chaining edits, and requires the token stream to match exactly:

* `accfix_body` — **0 edits**, reproduces exactly (1325 tokens)
* `rke_body` — **2 sanctioned chaining edits**, reproduces exactly (1068 tokens)
  1. gate miss `("BNE","DONE")` → `("BNE","BSC")`
  2. block end `("LBL","DONE")` → `("B","DONE")` (jump over the new blocks)

Two normalisation traps were hit building this check, both instrument bugs
rather than real failures: the proven file packs several instructions per line
while the combined file is PEP8-wrapped (so only the **concatenated**
whitespace-free token stream is comparable, never line-by-line), and the proven
file has a module-level `SUPP=30` **between** the two functions, so the body
slice must end at the returned list's final `]`, not at the next `def`.

## Files

| File | Purpose |
|---|---|
| `01_build_caves.py` | Assemble + round-trip the chained caves |
| `patch_blobs.json` | Blobs, addresses, gates, scaling constants |
| `02_build_vbf.py` | Patch APP VBF, repair sum8 → CRC16 → CRC32 |
| `03_verify.py` | Full X1–X5 suite |

## Remaining — on-vehicle validation ✅ done

Flashed; BCM boots with no safe-mode/integrity fault, and all four features are
confirmed working on the car:

1. ✅ **acc-fix** — RES+/LIM behave correctly (unchanged from its proven build).
2. ✅ **rke-lock** — one lock action per fob press.
3. ✅ **bscurrent** — MS `0x280` d0/d1 tracks HS `0x150` current.
4. ✅ **tpms-raw-ms** — MS `0x281` carries live raw pressure/temperature.

This is the build to keep as the current flashed image. Consumer decode contracts:
`IPC_MSCAN_BATTERY_CURRENT.md` and `IPC_MSCAN_TPMS_RAW.md` under
`/home/gl/Projects/ford/IPC/RE/config/`.
