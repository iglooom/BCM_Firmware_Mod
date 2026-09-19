# Session 3 — the acceptance chain, a real RS session, and the limits of injection

Companion to `run_lock.md` §7.18–§7.27. This is the narrative summary; the numbered sections
there hold the evidence and controls. Working steps only: `success_path.md`.

Vehicle: owner car, BCM `JV6T-14C094-AD`, serial `000690014659`, hardware `F1DT-14F119-EC`.
Research build `peek-rstrigger.VBF` (peek/poke/seq, later + CALLFN/RSCANCEL).

---

## 1. What was asked

Put an already-running engine into a remote-start session on a LOCK press ("run-lock"), so
the engine keeps running after the key leaves.

## 2. What was found — the chain, end to end

```
MS 0x100 (fob)
  -> RX image 0x40000918..1F          d7 & 0xF = 1 = LOCK        [7.4, wire-verified]
  -> APP_rke_command_code 0x40002DA2  0x1F81 / 0x1F91 live
  -> FUN_000ADE12 sequence machine    state 6 -> 7 -> 8 -> 2 -> 3 [7.21, 7.22]
       state 6 stores the fob ID at 0x4000966B  (LOCK press, ~3 s window)
       state 3 sets VERDICT 0x40002F7A = 1 + dirty 0x40003FFB/FFC
  -> consumers of the verdict (21 refs, 15 readers)               [7.18, 7.26]
       FUN_00080E10        -> turn-indicator ACK (450/350 ms)     [7.13, fun_80e10.md]
       APP_rs_machineA     -> seqState/gate/crank/relayB/CB1
       FUN_000AD924        -> run timer, 15-min budget, CANCEL bit [7.23]
```

**`FUN_000ADE12` calls nothing.** The whole chain is joined by dirty flags, not calls — which
is also why it resisted call-graph analysis for so long.

## 3. The result that worked

Two RAM writes, ignition off:

```
poke 0x40002F7A = 0x01      (verdict)
poke 0x40003FFB = 0xFF      (its dirty flag)
```

→ a **genuine remote-start session**: latch bit 7 set, `PwPck = 8`, PCM powered (747+ frames
of `0x280`), bus 34 → 67 IDs, run timer counting the 15-minute budget, indicator
acknowledgement. No PATS, no immobiliser. (`success_path.md` §5, `run_lock.md` §7.23.)

## 4. The result that answers the original question — negatively

The identical poke with the **engine running under the key** (`ign = 7`, `PwPck = 5`):
the acceptance **ran and was consumed** (dirty `0xFF → 0xFB`, one indicator double-flash),
but the stage released itself in 0.7 s — latch `0x00`, `PwPck` unchanged, timers never
started. Positive control: the same poke had opened a full session 20 minutes earlier.

⇒ **Run-lock as specified is refuted on this firmware** (§7.24).

## 5. What the operator's observations settled

Three findings came from the driver's seat, not from analysis:

| observation | consequence |
|---|---|
| "3–5 double-flashes, but a real RS does one" | my poke was repeating at 10 Hz → **the cave must be one-shot** (§7.23) |
| "I can't cancel it from the fob" | an injected session never walks the machine, so **no cancel path exists**; a correct cancel is verdict=0 **and** dirty=0xFF (§7.25) |
| "earlier programmatic start didn't flash" | **splits the paths**: verdict → flasher + session; machine-A state → session only (§7.26) |
| "BCM tries to power PCM, then stops" | the CALLFN runaway — twice (§7.25, §7.27) |

## 6. The CALLFN detour — and why it failed

The natural next question was *"call the 21 consumers one by one and see which opens the
session"*. The build had no way to invoke code, so a `CALLFN` service was added, verified and
flashed. It failed twice, for **two different reasons**:

1. **14 of 15 verdict readers are not callable code units** — branch-tail fragments with zero
   return instructions. Control: 24 % of functions image-wide have a return, but only 3 % in
   the RS region `0x0AC000..0x0AF000` (§7.26).
2. **The one genuinely callable function takes register parameters.**
   `APP_rs_machineA` dispatches 5 ways on `(r0 >> 2) & 7` in its second instruction and
   stores through `r4` in its tail. The cave preloaded only `r29/r30/r31` (§7.27).

My first diagnosis blamed only (1). It was real — and the build gate that enforces it is
worth keeping — but it was not the whole cause, and I said so at the site itself.

⇒ **Injection-style "call the consumer" does not fit this firmware.** The service, the
allow-list and the gate are sound; the approach is not.

## 7. Corrections made to earlier conclusions

| section | claim | status |
|---|---|---|
| §7.3 | key-outside bit is stripped from the RX image | **retracted** — my stale read; RAM matches the wire |
| §7.11 | the latch is gated on the ignition cell | **too strong** — it is 1 of 3 alternatives, two already open |
| §7.12 | PCM power-up / chirp was the genuine RS action | **retracted** — it was my own `C1E`/`CB1` pokes |
| §7.12 | the attempt lockout was blocking us | **retracted** — `attempt_count` never left `0x00` |
| §7.14 | latch bit 7 belongs to the immobiliser; close the work | **retracted** (§7.23) — bit 7 follows from the verdict |
| §7.25 | the CALLFN failure was "targets that never return" | **incomplete** (§7.27) — register parameters too |

## 8. Instrument bugs found (all mine)

- `candump can0 can1` in one process **silently drops the second interface** — cost one false
  "no fob press" null. Use one capture per bus.
- displacement scans miss pointer-form access (`se_stb rX,0x0(r27)`) and negative-rendered
  displacements (low half ≥ `0x8000`).
- `e_or2i` takes **two** operands; requiring three made the register tracker skip low halves.
- a 16-bit DID passed as a single byte (four helpers).
- reading a 1918-line file with `limit=2000` and writing it back **deleted a whole section** —
  use plain file I/O for read-modify-write on long documents.
- a verdict computed over *derived* fields printed "NO state movement" while the raw word had
  visibly changed.

## 9. Where it stands

**Achievable and proven:** a real remote-start session from two RAM writes (ignition off);
LOCK + key-outside detection exact on this module; individual RS outputs drivable; a working
session cancel (`0x40003CB2` bit 6, service `22 DE62`).

**Not achievable as specified:** run-lock — converting a key-started running engine into an
RS session. Refused at the output layer, with the acceptance itself demonstrably running.

**Not viable as an approach:** calling the consumers in isolation.

**Untested and still open:** whether the *machine-A state* path (the "no flash" route the
operator observed on an earlier start) behaves differently from the verdict path with the
engine already running. That is the one hypothesis this session did not close.
