# SUCCESS PATH — what has been made to WORK on the vehicle

**Scope rule for this file:** only steps that produced a *confirmed, observed* effect on the
real car. No hypotheses, no design proposals, no negative results. Every entry states the
evidence and the control that backs it. Failures, retractions and open questions live in
`run_lock.md`, `remote_start.md` and `vehicle_session_1.md`.

Module: **BCM `JV6T-14C094-AD`**, owner vehicle (serial `000690014659`, hardware
`F1DT-14F119-EC`, PBL V014), running the research build
`JV6T-14C094-AD_peek-rstrigger.VBF` (`sha256 8db67da2…`), whose guard and machine-A regions
are **byte-identical to OEM** — everything below was achieved with the stock decision logic
intact, using only the peek/poke service.

---

## 1. Read arbitrary BCM RAM on the live vehicle

**Works.** `work/bench/peek_read.py` / `peeklib.Peeker`.

Control on every run: known-truth read `0x000DE278 = 0x70E8E000`, an out-of-range refusal,
and a self-referential read. All three must pass or the run is refused.

```bash
python3 work/bench/peek_read.py accept
python3 work/bench/peek_read.py read 40002F5A
```

---

## 2. Write BCM RAM on the live vehicle

**Works.** `381_poke.py` `Poker.poke8()`, services `LOADVAL 0xDE4C` + `POKE8 0xDE52`.

Verified by a scratch-cell acceptance control (`0x40011024`: write, read back, restore)
before any result is credited.

---

## 3. Decode the RKE / remote-start command path

**Works, mapped end to end and confirmed on the wire.**

| element | address | confirmed by |
|---|---|---|
| RKE command code | `0x40002DA2` | live `0x1F81`/`0x1F91` on LOCK press |
| incoming fob ID | `0x40002DA4` | `0x02` on the operator's fob |
| RX image of MS `0x100` | `0x40000918`..`0x4000091F` | byte-for-byte vs wire (§7.4) |
| key-outside bit | `0x40000919` bit 7 | `0x97` outside / `0x17` inside, 190/190 vs 748/748 frames |
| LOCK command in RX image | `0x4000091F`, `d7 & 0xF == 1` | `0x00 → 0x11` on every press |

**Also confirmed:** the LOCK command reaches BCM RAM *identically* whether the ignition is
off or the engine is running — so the RX decode is **not** ignition-gated (§7.4).

---

## 4. Walk the LOCK + RS×2 sequence machine with a real fob

**Works — observed live, read-only.** `FUN_000ADE12`, state in `0x40009674` bits 12–15,
`param_3 = 0x400095EC`, `param_5 = 0x40002D20`.

Null window first (state stable at 6, fob ID `0x00`), then one real LOCK press:

```
t= 0.1   state=6  fobID=0x00                 parked, waiting for LOCK
t=11.6   state=7  fobID=0x02  cmd=0x1F81     LOCK PRESS -- FOB ID STORED
t=12.0   state=8  fobID=0x02                 advanced to the RS-accept state
t=15.0   state=6  fobID=0x02                 window expired; fob ID RETAINED
```

| fact established | value |
|---|---|
| state 6 = LOCK-registration arm | accepts `cmd & 0xF == 1` |
| stored fob ID cell | **`0x4000966B`** (`0x00 → 0x02`) |
| press window | **≈ 3 s** (`0x40009628` timer) |
| fob ID survives the timeout | yes |

Wire corroboration: MS `can1` `0x100` `d6:d7` = `1F 81` / `1F 91`, `d0` `0x02 → 0x0A`.

---

## 5. ★ Put the BCM into a GENUINE remote-start session

**Works.** Two pokes, ignition off, engine not running.

```python
poke8(0x40002F7A, 0x01)   # RS acceptance verdict  (FUN_000ADE12 state-3 output)
poke8(0x40003FFB, 0xFF)   # its dirty flag         (consumed by FUN_00080E10)
```

The other two guard terms were already satisfied on this vehicle and needed nothing:
`0x40002E40 == 3`, and the OR-group via `0x40002D20` bit 6.

**Observed result:**

| observable | before | after |
|---|---|---|
| session latch `0x40003CB0` | `0x00` | **`0x80`** (bit 7) |
| `PwPck` `0x40002F5A` | `0x01` | **`0x08` = remote start running** |
| `0x40003BA8` | `0xFF` | `0xBE` (bit 2 driven) |
| `0x40003BB8` | `0x00` | `0x03` published |
| stage state `0x40008B00` | `0x01016000` | `0x020A6000` |
| **PCM `0x280`** | **0 frames** | **747+ frames — POWERED** |
| CAN IDs on the bus | 34 | **67** |
| **run timer** | `0` | **counting to `0x000DBBA0` = 15 min** |

**Operator-observed on the car:** turn-signal double-flash acknowledgement;
*"all other seems to be working"*.

### What this proves

- The remote-start session is reachable **without the immobiliser and without PATS forgery** —
  it follows from the RS verdict being accepted, exactly as `FUN_00080E10` implements.
- The session **sustains itself**: the run timer owns its lifetime (15-minute budget, matching
  `FUN_000AD888`'s `(cfg*5+5)*60000`).
- Clearing latch bit 7 afterwards did **not** end the session (`PwPck` stayed `8`, PCM stayed
  powered) — bit 7 is an indicator/arming bit, not the holder.

### ⚠ SCOPE LIMIT — this works only from a NON-RUNNING state

The identical poke was repeated with the **engine running under the key**
(`ign = 0x07`, `PwPck = 0x05`, `0x280` present) — the run-lock case. Result:

- the acceptance **ran and was consumed** (dirty flag `0xFF → 0xFB`, bit 2 = `n=5` cleared),
- the operator saw the **single double-flash** (one-shot fix confirmed working),
- but the stage **released itself in 0.7 s**: latch stayed `0x00`, `PwPck` stayed `0x05`,
  run timers never started.

⇒ **This recipe does not convert a running engine into a remote-start session.** It is a
demonstrated capability from ignition-off only. Full detail and controls: `run_lock.md` §7.24.

### ⚠⚠ SAFETY — a poked session CANNOT be cancelled from the fob (operator-observed)

> *"when we previously ran our successful RS, I can't cancel that RS from the keyfob by
> pressing the RS button, as usual. Just turned ignition ON from the button and turned OFF
> works."*

**Explanation, verified in `FUN_000ADE12` (`494`):** the cancel path lives *inside* the
sequence machine and requires it to have **walked** there:

```c
case 4: if (CB5 b3 || p5[0x271]==1 || p3[0x94] b16) { state := 5; verdict := 0; }
case 5: if (!(cmd>>4 & 1) && p5[0x84] == p3[0x7F]) -> LAB_000AE060

LAB_000AE060:  p3[0x3C] = 0
               p5[0x25A] = 0        // VERDICT CLEARED
               DAT_40003FFC = 0xFF
               DAT_40003FFB = 0xFF  // DIRTY SET -> forces re-evaluation
               state := 6
```

**Measured during the live session:** `0x40009674 = 0x1E0A6688` → **state 6**. State 6 accepts
only `(cmd & 0xF) == 1` (LOCK); an RS button press (enum 8) is **ignored** there. Because the
verdict was injected directly, the machine never walked `6→7→8→2→3→4→5`, so **no cancel path
existed to run**. The fob was not being ignored by the session — the session was never
reachable from the fob in the first place.

**My "restore" was also incomplete.** A real cancel writes verdict `= 0` **and** dirty
`= 0xFF`; I wrote verdict `= 0` with dirty `= 0x00`, so `FUN_00080E10` was never re-run and
never released. That is why it kept running until the operator cycled the ignition.

**Predicted correct cancel** (falsifiable, untested):
`poke verdict = 0x00`, then `poke dirty = 0xFF` — exactly what `LAB_000AE060` does.

⇒ **Design rule for any cave:** a cave that injects the verdict directly creates a session the
driver **cannot stop with the fob**. Ignition ON→OFF was the operator's only working remedy.
Any such cave MUST provide its own cancel (verdict `0` + dirty `0xFF`) bound to a real
input, or it must walk the state machine properly instead of injecting.

### The one-shot constraint (operator-diagnosed)

> *"during this poke the turn signals flash about 3-5 double-flashes; on a regular RS it makes
> one double-flash"*

The dirty flag was poked at 10 Hz for 10 s, so the guard accepted **repeatedly** — each accept
re-armed and re-published. A real fob RS sets it **once**.

⇒ **Any cave must set the dirty flag ONE-SHOT, on the press edge only, never per tick.**
Same class of self-defeat as `vehicle_session_1.md` §14.5.

---

## 6. Drive individual remote-start outputs

**Works** (each attributed by single-variable arms with null windows):

| output | cells | evidence |
|---|---|---|
| **PCM power relay** | `0x40003C1E` b3 + `0x40003CB1` b7 | 574 × `0x280` with, 0 without — clean A/B |
| **horn / chirp** | `0x40003CE5` b5 | stimulus-locked to that arm alone |
| AD888 run-timer state | via `PwPck = 8` | state `2 → 3`, reproducible |
| cluster reaction | via `PwPck = 8` | operator saw "buckle up" popup |
| session state `S` | `0x40003CB5` b3 | held `S = 2`; clearing it dropped `S` to 1 |

---

## 7. Identity and integrity facts confirmed on hardware

| fact | value |
|---|---|
| this car's RS config word | `0x40001E60 = 0xE303003C` (bit 29 set = RS enabled) |
| bench unit's config | `0xC103003C` — **differs**, bench is not RS-configured |
| flash default | `0xC003003C` |
| RS run budget | `0x000DBBA0` = 900000 ms = **15 min** |
| RS attempt lockout | cfg bit 25 = 1, limit `0x36EE80` = **60 min** |
| crash latch → DID `5B17` | proven on bench: `0x40001D82` b7 `0 → 1 → 0` |

---

## 8. Research build v2 — CALLFN + RSCANCEL (built, verified, NOT yet flashed)

`JV6T-14C094-AD_peek-rstrigger.VBF`
`sha256 d2da93cfa56b559b32a7ea0d25a9b31435cbfe4c5f153819e6da1a983cc3f0ca`
Built by `301_build_cave.py` → `303_build_vbf.py`, verified by `304_verify.py`:
**ALL CHECKS PASSED** (`logs/506_build2.out`, `logs/507_verify2.out`).

Adds two services to the existing peek/poke build:

| request | name | effect |
|---|---|---|
| `22 DE60 <a31..a0>` | **CALLFN** | call an allow-listed function |
| `22 DE62` | **RSCANCEL** | set `0x40003CB2` bit 6 |

**Why CALLFN exists.** The question *"which of the verdict consumers actually opens the
session?"* could not be answered — the old build had no way to invoke code (probed live:
every candidate DID → `NRC 0x31`). Allow-list, refusing anything else with echo `0xDEBC`:

| entry | function |
|---|---|
| `0x0ACCD4` | `APP_rs_machineA` — writes seqState/gate/crank/relayB/CB1 |
| `0x0AD924` | `FUN_000AD924` — the session clock: runT1/runT2/state/gate |
| `0x080E10` | `FUN_00080E10` — the flasher; **control**, should only flash |
| `0x0AD888` | `FUN_000AD888` — run-duration timer |
| `0x0AE8DC` | `FUN_000AE8DC` — machine A stage-1 arm |

**Why RSCANCEL exists.** `FUN_000AD924` ends the session when `0x40003CB2` bit 6 is set —
it zeroes remaining time, elapsed, timer2 and clears the gate bits. §5 records that we had
**no stop command** and the operator had to cycle the ignition. This is the firmware's own.

### Build-safety record

- assembler round-trips the OEM hook instruction — **gate passed**
- all three cave regions verified virgin `0xFF` — **gate passed**
- every address construction verified by disassembly — **gate passed**
- analysis addresses confirmed **byte-identical** between `cflash.bin` and
  `flash_merged.bin` (6/6) before any code was written — the two Ghidra projects are
  different, so this is not optional
- `DE60`/`DE62` probed **free on the live vehicle** (NRC 31) with two served-DID controls
  passing, *before* the freeness claim was written into the verifier
- integrity repaired in order: internal `sum8` → per-block CRC-16 → file CRC-32

⚠ Two verifier failures on the first pass (`logs/505_verify.out`) were **stale
expectations**, not build defects: V1 did not know `0x40003CB2` was a declared target and V3
did not know the new DIDs. Fixed by declaring them in the *builder's* output so `304`
derives them (AGENTS.md: a verifier must derive its expected set), **not** by relaxing the
checks.

⚠ One assembler rejection: `se_mtlr r9` is invalid. Mined the image instead of guessing a
second spelling — the OEM's own indirect-call idiom is `se_mtctr` + `se_bctrl` (678/510
uses), which also leaves LR intact so the saved return address survives the callee.

### ⚠⚠ Risk, stated plainly

The callees are **branch-tail fragments** that inherit `r29`/`r30`/`r31` (`500`:
`FUN_000AD924` reads `unaff_r30`/`unaff_r31`). The cave preloads them from
`0x40011050/54/58`, which the host must set first — but **a callee that faults will hang or
reset the BCM.** Acceptable only because the module is reflashable.

### ⚠⚠ v2 CALLFN — FOUR TARGETS WERE NOT CALLABLE (incident, `run_lock.md` §7.25)

The first live `CALLFN 0x080E10` **never returned**: the BCM executed real RS code including
the PCM-power path (operator saw the PCM attempt to power for ~1 s), and the cave could not
send its reply. Cause: **4 of the 5 allow-listed addresses are branch-tail fragments with
no return instruction** — only `0x0ACCD4` (`APP_rs_machineA`, 440 insns, 1 `se_blr`) is a
real function.

Fixed by a **build gate** that refuses any non-returning `CALL_ALLOW` entry, consulting the
analysis image (13588 functions vs the build project's 2249) and re-verifying byte-identity
per address. Proven with a negative control: passes `0x0ACCD4`, refuses `0x080E10`, aborts.

Rebuilt: `sha256 8496b945298b90faa246c5200e0847110dec61897aae3b711d898d20bd7d2712`,
ALL CHECKS PASSED, `CALL_ALLOW` = `0x0ACCD4` only.
**The flashed v2 cave still permits all five** — `508_callfn_host.py` refuses the four
host-side until a reflash.

Vehicle self-recovered in ~1 s; verified stable, all RS cells at baseline, no damage.

### Test order after flashing (`508_callfn_host.py`)

```
probe              # services alive; bad address must echo 62 DE BC
cancel             # the SAFE one -- proves a stop command exists
call 0x080E10      # control: the flasher should flash and nothing else
call 0x0AD924      # the session clock -- the real candidate
sweep              # all five, one at a time, snapshot around each
```

---

## Reproduction checklist
1. `peek_read.py accept` — all three controls must pass.
2. Baseline every cell **before** any stimulus; run a **null window** with no writes.
3. Capture `candump` **per interface** — one process per bus. A single
   `candump can0 can1` silently drops the second interface (cost one false null).
4. Verify `0x280` presence before trusting any powertrain cell (§14.4 stale-decode trap).
5. Apply the stimulus **one variable at a time**, with the operator reporting physical effects.
6. Restore every written cell and **re-read to confirm**.
