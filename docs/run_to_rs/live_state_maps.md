# Live state maps — genuine RS vs normal key run (read-only, on the car)

Captured with `work/run_to_rs/30_monitor.py` (peek only, no writes) on the flashed
`peekpoke-pwpck` build, arm word disarmed. Two ground-truth states:

| field (cell) | genuine RS (fob) | normal key run | poke-synth (glitched) |
|---|---|---|---|
| PwPck 0x40002F5A | 8 | 5 | 5 (or 8 w/ remap) |
| **ign 0x40002E3F** | **1** | **7** | 6/7 |
| **S (0x4000967C>>18&3)** | **1** | **1** | 2 (abnormal, caused by my writes) |
| **latch b7 0x40003CB0** | **1** | 0 | 0 |
| CB5 b3 0x40003CB5 | 0 | 0 | 1 (my poke) |
| CE5 b5 0x40003CE5 | 0 | 0 | 1 (horn!) |
| verdict 0x40002F7A | **0** | 0 | 1 (my poke) |
| E40 0x40002E40 | 3 | 3 | 3 |
| alt-B b6 0x40002D20 | 1 | 1 | 1 |
| runT1/T2 0x40009620/58 | counting (~15min) | 0 | 0 |
| gate 0x40009680 | 35827FFF | 34807FFF | 34827FFF |
| stage 0x40008B00 | 01016000 | 01015200 | 020A5200 |
| CB1/C1E (relays) | 80 / 08 | 00 / 00 | 00/00 |

## Conclusions (evidence-grounded, supersedes the S==1 guess in run_lock 7.7)

1. **S == 1 in BOTH genuine-RS and normal-key-run.** The earlier reading of
   "S=2 blocks the latch" was an artefact of my own pokes forcing the RS machine
   into an abnormal S=2. Normal running is S=1.

2. **The sole real discriminator is the ign-code 0x40002E3F: 1 (RS) vs 7 (key).**
   In genuine RS the key is NOT in RUN, so the BCM holds ignition itself, ign=1,
   S=1, latch=1, relays CB1=0x80/C1E=0x08 on, run timers counting.
   Under the key, ign=7 and the latch never sets.

3. **verdict 0x40002F7A == 0 during genuine RS.** Forcing the verdict was never
   the right lever; the latch is held by the ign=1 / session machinery, not by
   the fob verdict cell.

4. **Forcing the verdict on a running engine is DANGEROUS.** ign==7 && PwPck==5
   is the teardown trigger in FUN_000AD26C; it touched the PCM power relay and
   STALLED THE ENGINE on the bench-in-car test. Do not repeat on a running engine.

## What "drop main ignition while engine runs" would actually require
Make the BCM stop seeing the key in RUN, i.e. override the ignition supervisor
(FUN_0006A69A..0006B3A4, writes ign=7 from the key-switch sense) so ign reads 1
while the engine runs. That is analysis sub-goal B — the invasive path — and it,
not the PwPck remap, is what lowers ignition. The PwPck 5->8 remap is necessary
(the run machines gate on it) but provably NOT sufficient.

Logs: docs/run_to_rs/transition_rs_to_run.log (normal run, 60s),
genuine-RS snapshot inline in chat 2026-09-15.
