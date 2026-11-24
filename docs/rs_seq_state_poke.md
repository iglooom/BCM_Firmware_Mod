# Can we poke the RS press-sequence state machine instead of emulating presses?

**Short answer: no — poking the state nibble does not remove the need to present the
button commands, because every accepting transition re-tests the *live* RKE command and
fob ID. There is also a live driver that zeroes the nibble.**

Target: `JV6T-14C094-AD`. Project: `ghidra_proj_fullflash` / `BCM_OwnerFlash`
(`work/which_proj.py` resolves all four addresses there; `ghidra_proj` reports UNSWEPT,
which is a wrong-project artifact, not a finding).

Scripts: `work/owner/320_rs_state_word_writers.py`,
`work/owner/321_rs_state_nibble_masks.py`, `work/owner/322_acb92_callers.py`.

---

## 1. The machine, and where its state lives

`APP_rs_seq_machine @ 0x000ADE12` — 147 lines, **zero function calls**, hands its result
to the next stage by dirty flag.

```text
state word    = param_3[0x88] = 0x40009674,  state = (word >> 12) & 0xF
param_3       = 0x400095EC   (RS block)
param_5       = 0x40002D20   (RKE struct)
stored fob ID = p3[0x7F]     = 0x4000966B
incoming  ID  = p5[0x84]     = 0x40002DA4
live command  = p5[0x82]     = 0x40002DA2  (APP_rke_command_code, 16-bit)
verdict       = p5[0x25A]    = 0x40002F7A, dirty 0x40003FFB / 0x40003FFC
```

Accepting path:

| state | requires | becomes |
|---|---|---|
| 6 | `(cmd & 0xF) == 1` (LOCK) + validity + `ID != 0` | 7, **stores fob ID** |
| 7 | validity + fob match + `(cmd >> 4 & 1) == 0` | 8 |
| 8 | `(cmd & 0xF) == 8` + validity + fob match | 2 |
| 2 | validity + fob match + `(cmd >> 4 & 1) == 0` | 3 |
| 3 | `(cmd & 0xF) == 8` + validity + fob match + **`(cmd >> 4 & 1) != 0`** | **verdict = 1** |

## 2. Why poking does not help — the states are not a counter

The nibble is **not** a press tally that advances on its own. Every arm above re-reads
`0x40002DA2` and `0x40002DA4` at the moment it runs. Poking the nibble to 3 still leaves
case 3 demanding a live enum-8 command with bit 4 set and a matching fob ID before it
writes the verdict.

So a poke can skip at most the *earlier* transitions; it cannot skip the final command
presentation. The emulation we would have to build is the same emulation either way.

> ⚠⚠ **REFUTED ON THE VEHICLE — see `vehicle_session_rs_seq.md` §3.**
> An earlier revision of this section said: *"the two RS presses are distinguished by bit 4
> of the command code"*, citing the bench's `0x1808` / `0x1818` pair as two press types.
> **That is wrong.** The wire shows bit 4 toggling `0,1,1,0,1` **within a single held
> press** — it is part of the rolling counter in the high bits of d7 that
> `remote_start.md` §1 already identified. The two bench values were two samples of one
> counter, not two press types.
>
> The *code* reading was right (`(cmd>>4)&1` is tested literally in cases 2/3/7); the
> error was inferring **meaning** from it. `AGENTS.md` §8: match the firmware's internal
> representation, not assumed wire semantics.
>
> What actually advances the machine: **successive arriving frames** of one held enum-8
> command while the counter varies. One press walks `8 → 2 → 3 → verdict`.

## 3. There is also a live driver that clears the nibble

`321` recovered the mask each writer of `0x40009674` actually applies, decoding
`e_rlwimi rA,rS,SH,MB,ME` (MSB-numbered) and signed `e_andi` immediates.

| | count |
|---|---|
| WRITE references to `0x40009674` | 30 |
| in-machine (the transitions themselves) | 7, **all** classified CONTESTING |
| external, harmless (other fields of the packed word) | 23 |
| **external, overlapping mask `0x0000F000`** | **3** |

Controls: positive = the machine's own transitions must be flagged (7/7 ✅); negative =
some external writes must come back harmless (23 ✅), so the test discriminates rather
than flagging everything.

The decisive one is `0x000ACC96` in `FUN_000acb92`:

```c
uVar1 = APP_rs_machineA_state;              // 0x40009674
APP_rs_machineA_state = uVar1 & 0xffff0fff; // unconditional clear of bits 12..15
```

It tests nothing. `322` found it has exactly **one** caller, `FUN_000aeaee @ 0x000AEB00`,
which calls it unconditionally at the top of its body.

> ⚠ **OPEN — the cadence of `FUN_000aeaee` is not established.** If it runs every RS-task
> pass, a poked nibble is erased before the machine next runs, which is the same failure
> mode as `0x40009678` in `vehicle_session_1.md` §15.5 (poke reverted within ~4 s, because
> the field is re-derived each tick). If it is only a reset/teardown path, a poke could
> survive. The §2 argument does not depend on this, so it was not pursued further.
>
> Note the machine's own vehicle-confirmed trace (state 7 held ~3 s) is *evidence against*
> a per-tick clear, so do not assume the pessimistic reading either. Measure it with
> `peek` before building anything that relies on it.

### Instrument failure worth keeping (rule 17/39)

`321`'s first revision matched bare `0x4000` literals and reported **eight** external
nibble writers. All eight were `e_lis rX,0x4000` address synthesis, not masks — and it
missed every genuine mask, because the real encodings are `e_rlwimi` with MB/ME and
`e_andi` with a *signed* immediate (`-0xf001` == `0xFFFF0FFF`). Its own positive control
failed (0/7 in-machine writes flagged), which is what caught it. The checker was
corrected and made stricter, not weakened.

## 4. Consequence for the handover design

The existing pseudo-RS build already publishes a synthetic internal RFA command with
`d7 = 0x41`, and `0x41 & 0xF == 1` — the LOCK enum. So the proven RFA-publish cave is
**already the mechanism** that drives state 6 → 7 and stores the fob ID. Reaching the
verdict needs the same cave to publish two further commands with low nibble 8, differing
in bit 4, with the captured fob ID in `d4`.

That is strictly less machinery than a poke plus a command presentation, and it stays on
the OEM path the whole way. No new hook is required.

**Not established:** that publishing those two commands actually produces the verdict on
the vehicle. The static path is read; the run has not been made.
