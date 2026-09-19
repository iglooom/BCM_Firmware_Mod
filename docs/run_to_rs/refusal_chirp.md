# RS refusal-chirp (horn) — decode and the failure-reason register

The single-beep horn during an RS attempt is the **refusal chirp**. Traced from
the horn bit to its deciding conditions. Read-only analysis.
Decompiles: `dec_horn.txt`, `dec_rsmachineA.txt`. Refs: `34_horn_refs.py`,
`35_cb5_horn_gate.py`.

## Chain: what actually makes the chirp
- Chirp bit = **`0x40003CE5` bit5 (mask 0x20)**. Set/cleared by a small horn
  state machine `FUN_000AE6F8` / `FUN_000AE7E4` / `FUN_000AE7A6`.
- That horn machine is **gated by `0x40003CB5` bit3** (`CB5 b3`). When `CB5 b3`
  is clear the machine takes the normal path (`*param_1 = in_r0+10`, count up);
  when set it takes the abort/reset path and the chirp is emitted.
  → matches live measurement exactly: genuine RS `CB5 b3 = 0` (no chirp);
    my poke-synth `CB5 b3 = 1` (chirp).
- **`0x40003CB5` bit3 is set by the RS core `APP_rs_machineA` (0xACD52)** via
  `DAT_40003CB5 |= 8` at 0xAD172 / 0xACD76, together with dropping the relay
  (`DAT_40003CB1 &= 0x7F`, `APP_rs_relay_pair_B &= 0xF7`).

**So: chirp == APP_rs_machineA aborted the RS session** (set CB5 b3, dropped
relays). It is literally the "RS did not hold" annunciation.

## Where the abort is decided (APP_rs_machineA, state uVar14==2 = crank/run watch)
param_5 base = 0x40002D20 (param_5[0x11f]=ign, [0x120]=ign mirror, [0x23a]=PwPck).

Entry gate (line 73): reached if `param_5[0x25a]==1 OR DAT_40003CC3<0 OR
(0x40003CE5>>5&1)!=0`.

1. `if (param_5[0x11f] < 2 || param_5[0x120] != 3)`  (ign<2 OR mirror!=3)
   - Running under key: ign=7, mirror=7 → TRUE → enters.
   - `if (param_5[0x23a]==8)`  **PwPck==8 (our remap!)** →
       `param_2+0x94 |= 0x10000` and **does NOT drop the relay** — i.e. the
       PwPck 5→8 remap genuinely dodges the immediate abort here. ✔ confirms the
       remap was necessary.
     `else` (PwPck!=8) → assert relay `DAT_40003CB1|=0x80`, then the big
       precondition OR (lines 84-89). If the crank/resume timers
       (`param_2+0x38/0x48` vs limits `+0xc/+0x1c`) do not complete → line 131:
       **`DAT_40003CB5 |= 8` (ABORT+chirp), drop relays, zero timers.**
2. `else` (ign>=2 && mirror==3) → line 142: immediate `DAT_40003CB5 |= 8` abort.

## ★ The failure-reason register: DAT_40003A98  → exposed as UDS DID 0xDD88
When the session bails to fail-code `param_5[0x271]=2` (line 161), the firmware
writes a packed 32-bit **diagnostic bitmask to `0x40003A98`** (lines 177-186),
one bit per unmet precondition.

**This register is readable over UDS without any patch.** `APP_did_did_DD88_read`
(0xE1E42, index 221, reached via APP_did_dispatch_switch) returns the top 3 bytes
of `0x40003A98` big-endian:
```
resp[0] = (mask >> 24) & 0xFF   // bits 31..24
resp[1] = (mask >> 16) & 0xFF   // bits 23..16
resp[2] = (mask >>  8) & 0xFF   // bits 15..8
```
So: **`22 DD88` on the BCM (req 0x726 / resp 0x72E) returns the RS fail-reason
mask**. All meaningful blocker bits (12..31) are in these 3 bytes; the low byte
is not returned but carries no mapped bit. This is the clean instrument — poll
`22 DD88` right after an RS attempt instead of peeking SRAM.

Decoded bit map — EXACT, from raw disasm 0xACF82..0xAD060 (verified shifts,
masks and polarity). param_5 base = 0x40002D20, param_2 = RS-context struct.
"blocker" = bit is 1 when RS could NOT proceed for that reason.

| bit(s) | source cell / expr | set (=1) when | note |
|----|----|----|----|
| 31 | `0x40002F92` b0 (`param_5[0x272]^1`) | permission/enable bit0 == 0 | master RS-permit clear |
| 29 | `0x40002E1C` (`param_5[0xfc]!=1`) | state cell != 1 | RS state-machine not in expected state |
| 26 | `0x40002E5A` u16 vs `param_2+0x74` | NOT(0x40002E5A < param_2+0x74) | crank/hold timer not yet within window |
| 24 | `0x400095E4` b0 (`<<24`) | secondary abort flag set | written by APP_rs_announce_consumer |
| 23 | `0x40002E7D` (`param_5[0x15d]!=0`) | cell != 0 | inhibit flag |
| 22 | `0x40001D82` b15 (`>>0xf`) | high bit of 0x40001D82 set | powertrain/status high flag |
| 21 | `0x40002E5D` (`param_5[0x13d]!=0`) | cell != 0 | inhibit flag |
| 21–27 | `0x40003D04` via `cntlzw`, field `(clz&0xFE0)<<20` | encodes highest-set-bit index of 0x40003D04 | multi-bit sub-reason field (overlaps single bits above — read 0x40003D04 directly to resolve) |
| 19 | `*unaff_r28` b6 (`>>6`) | RS request bit still held | button/request latch |
| 18 | `0x40003C1B` b3 | external inhibit input C1B.3 | door/hood/brake group |
| 17 | `0x40003CB3` b6 | external inhibit input CB3.6 | input group (writers @0xDA68A/0xDB53E) |
| 16 | `0x40003C1B` b4 | external inhibit input C1B.4 | door/hood/brake group |
| 15 | `0x40003C1B` b5 | external inhibit input C1B.5 | door/hood/brake group |
| 15–20 | `0x40002E5F` via `cntlzw(param_5[0x13f]^2)`, `(clz&0x1FFE0)<<15` | encodes if 0x40002E5F != 2 and where | multi-bit sub-reason field; ==2 is the OK value |
| 14 | `0x40003CB3` b7 | external inhibit input CB3.7 | input group |
| 13 | `0x40003CA2` b2 | external inhibit input CA2.2 | input group (writers incl RX copiers 0xF3FCE/0xF40D0) |
| 12 | `0x40003CA2` b1 | external inhibit input CA2.1 | input group |

NOTE on overlaps: two `cntlzw` (count-leading-zeros) fields at bits 21-27 and
15-20 pack a *sub-reason index* over the single-bit flags in the same range. To
read cleanly, ALSO peek the raw source cells (`0x40003D04`, `0x40002E5F`) rather
than trusting only the packed bits. All single-bit external inputs
(`0x40003C1B`, `0x40003CB3`, `0x40003CA2`) are the RS entry-inhibit group (hood
/ door / brake / gear-not-P / bonnet etc.) — their exact physical mapping needs
one capture correlation (open a door, read DID DD88) but each row already names
the precise cell.bit to watch.

## How to use it (read-only, on car)
1. DID `22 DD88` → resp[0..2] = mask[31:24],[23:16],[15:8].
2. Reconstruct mask = resp0<<24 | resp1<<16 | resp2<<8.
3. Any bit set = that row's reason blocked RS. Correlate by toggling the named
   input (e.g. open hood/door) and re-reading DD88 to pin each external bit.
4. Compare genuine-fob-RS vs key-run vs poke-attempt masks — differing bits are
   the true blockers to synthesize.

## ON-CAR RESULT (2026-09-15): DD88 reads ZERO in every config — and that is CORRECT
Tested `22 DD88` across key-run, remap-armed, and verdict-poke states: all
`0x00000000`. Instrument validated decisively: poking `0x40003A98 = 0xAABBCCDD`
then reading `22 DD88` returned `AA BB CC` — handler and byte offsets are exact,
so the zeros are genuine, not a tool fault.

**Why it is structurally zero for us:** `0x40003A98` has exactly ONE functional
writer, `APP_rs_machineA` @0xAD098 (`e_stw r5,0x3a98(r30)`), and is otherwise only
cleared by boot SRAM-init (`APP_clock_sram_init`). That store latches (never
re-cleared at runtime). Its guard (decode lines 150-161) requires:
```
APP_rs_session_latch bit7 SET   (a session actually latched)
  AND PwPck == 8
  AND one entry-inhibit condition true   → bail to fail-code 2 → write 0x40003A98
```
In every poke attempt the **session latch never set** (0x40003CB0 b7 stayed 0),
so this branch never executed and the register was never populated. DD88 speaks
DOWNSTREAM of the latch — exactly the thing we cannot get to set. It therefore
cannot diagnose our upstream wall (latch won't set under the key).

**Consequences / next probes:**
- To make DD88 speak: genuine fob-RS (latch sets) THEN trip an inhibit (open
  hood/door) → forces fail-code-2 → 0x40003A98 gets the real inhibit bitmask.
  Useful for mapping the entry-inhibit group (door/hood/gear), not for the
  "why won't it latch under the key" question.
- The real upstream diagnostic is the latch guard chain itself (the S-field /
  ign-code path in ign_supervisor.md), instrumented by peek — not DD88.

## The successful-resume path (what SHOULD happen instead of chirp)
Lines 106-120: when `param_2+0x94 bit23` set AND a nested precondition block
(107-113) all true — notably `param_5[0x11f]<2 && param_5[0x120]==3`
(**ign<2 and mirror==3**, i.e. the genuine-RS ign values!),
`param_5[0x238]==0`, `param_5[0x3a]==3`, `param_5[0x10e]==1`, `param_5[0x273]==0`,
`DAT_400095E4==0`, `param_5[0x13f]!=2` — it sets `param_5[0x271]=1` and advances
`iVar13=3` (next phase, success). Otherwise it falls to the abort.

→ The resume path itself REQUIRES **ign < 2** (the RS ign value). This is the
same wall found in `ign_supervisor.md`: while the key holds ign=7, the resume
precondition `param_5[0x11f]<2` is false, so even with PwPck=8 the machine cannot
take the success branch and eventually aborts → chirp. The chirp is therefore a
*symptom of the ign-code wall*, not an independent gate.

## Takeaways / leads
1. **The chirp is the abort annunciator** of `APP_rs_machineA`; it fires because
   the resume precondition `ign<2 && mirror==3` cannot be met under the key.
2. **PwPck=8 does help** — it dodges the first immediate abort (line 76), which
   is why with the remap armed the engine survived 17s vs stalling without it.
3. **`0x40003A98` is a live failure-reason register** — read it after any RS
   attempt to enumerate exactly which preconditions block, instead of guessing.
4. Next instrument step (on car, read-only): during a genuine fob RS AND during
   a poke attempt, dump `0x40003A98`, `0x40003CB5`, `0x40003CB1`,
   `APP_rs_relay_pair_B`, `param_2+0x88/0x90/0x94` and diff — the bits that
   differ are the true blockers.
