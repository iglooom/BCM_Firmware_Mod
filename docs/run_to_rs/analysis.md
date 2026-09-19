# run → remote-start conversion — full structural analysis

**Goal (operator):** with the engine already running under the key, make the BCM switch
into *remote-start mode* so the **main ignition drops** and the cluster goes into the dark
"one-message, not lit" remote-start indication.

**Status:** structure fully disassembled. The blocker is now identified precisely and is
**structural, not a single missing bit** — but it is narrower and better understood than the
old "immobiliser" framing. Two genuinely different sub-goals are separated below.

Source project: `ghidra_proj_fullflash` / `BCM_OwnerFlash` (`cflash.bin`), `JV6T-14C094-AD`.
Decompiles: `docs/run_to_rs/dec_batch1.txt` (RS core), `dec_batch2.txt` (ign supervisor + TX
composer). Reference map: `work/run_to_rs/10_refs.py`.

---

## 1. The one discriminator that separates the two modes

Across the **entire** BCM, "this is a remote-start run" vs "this is a normal key run" is
decided by a single received enum:

```
RXsig_PwPck_D_Stat  (RAM 0x40002F5A)     <- HS-CAN 0x280 d4 & 0xF, TRANSMITTED BY THE PCM
    5 = Running_Running        (normal key start)   [CAN-MS 0x415 enum, confirmed]
    8 = Running_RemoteStarted  (remote start)       [CAN-MS 0x415 enum, confirmed]
```

The BCM only **reads and relays** it (re-broadcast to the IPC on MS `0x415` `PwPck_D_Stat`).
It is a PCM output; the PCM sets 8 only when *the PCM itself* was remote-started. On a key
start the PCM reports 5 forever, and **the BCM cannot make the PCM say 8.**

Every remote-start sustain/teardown machine gates on `== 8`:

| machine | addr | gate on PwPck | effect if not 8 |
|---|---|---|---|
| Machine A top-state (`FUN_000AE8DC`) | `0x0AEA0E` | `T:1→2` needs `PwPck==8 && gate bit23` | never confirms run |
| Run-duration timer (`FUN_000AD888`) | `0x0AD8D2`/`0x0AD91C` | arm+sustain need `PwPck==8` | budget never starts / stops |
| Output/teardown (`FUN_000AD26C`) | 4 sites | `ign==7 && PwPck==5` ⇒ exit/teardown | actively dismantles |

`0x40002E3F` (ign-code) = **7** ("running under key") and `PwPck` = **5** are the firmware's
literal encoding of *engine running under the key*, and `FUN_000AD26C` detects that exact
pair in four places and takes the teardown branch every tick.

**This is exactly the operator's symptom** ("ignition on → only the turn-signals blinked",
`run_lock.md` §7.24): the fob-verdict one-shot was *accepted* (`FUN_00080E10` ran the lamp
acknowledgement = the blink), but the session machines refused to sustain because
`PwPck != 8`, so the latch never set and everything released in ~0.7 s.

### Why the ignition-off path works and the key-run path does not
- **Ignition-off remote start:** the PCM is remote-started → PCM reports `PwPck = 8` → all
  three machines sustain. Confirmed on the car (`run_lock.md` §7.23: latch `0x80`, PCM 747
  frames, 15-min timer counting, dark-ish dash acknowledgement).
- **Engine running under key:** PCM reports `PwPck = 5` → machines tear down. Structural.

---

## 2. The cluster "dark dash" signal path (BCM → IPC), fully mapped

`FUN_0004c0ea` is the **master MS-CAN TX signal composer** (packs every BCM→IPC signal via
`VOL_sig_set8`). Its first act:

```c
VOL_sig_set8(&PTR_DAT_00141f58, APP_power_mode);   // APP_power_mode 0x40001D85 -> MS 0x80
```

So the cluster's normal-vs-RS indication is driven by these BCM-owned signals:

| MS frame | signal | RAM source | role for the dark dash |
|---|---|---|---|
| `0x80` d2 hi-3 | `APP_power_mode` (`PwMdeExten`/`CarMode`) | `0x40001D85` | **4 = remote-start mode** (measured: RS run → `0x80` d2 = `0x80`/`0x81`; normal run → power_mode 0) |
| `0x3A0` | `Ignition_Status` | BCM ign supervisor | `1=Off 2=Acc 4=Run 8=Start` — cluster reads this too |
| `0x1A4` d0[5:4] | `RStrtKey_D_Rq` | `0x40002F7A` verdict path | `1=RStart_RequestOK 2=Shut-Down` (the "press to continue" prompt) |
| `0x295` | `RemoteStrt_T_Actl` | run timer | the RS countdown minutes |
| `0x415` | `PwPck_D_Stat` | `0x40002F5A` (from PCM) | `8=Running_RemoteStarted` |

`APP_power_mode` is a **struct field** (`0x40001D80 + 5`) with a live per-tick driver
(`FUN_00087486` and the `0x87xxx–0x8Cxxx` supervisor), so a raw poke is overwritten. It is
set to 4 by `FUN_00087486` when `APP_lock_request_input==1 && power_mode!=3`
(`remote_start.md` §6) — i.e. it already has a legitimate entry that only fires in the RS
context.

---

## 3. The ignition-code supervisor — why "main ignition off" is the hard part

`0x40002E3F` (ign-code, read by 375 functions) is written **7/9/2/0** every tick by the
physical-ignition/power supervisor cluster `FUN_0006A69A … FUN_0006B3A4`
(`dec_batch2.txt`). It is derived from the actual ignition-switch / PCM power state, not from
RS logic. Representative writer `FUN_0006B184`:

```c
// running/started branch -> ign-code := 7, refresh publish shadow
*(undefined1 *)(r29 + 0x11f) = 7;   // 0x40002E3F = 7  (Running)
```

"Main ignition off while the engine runs" means overriding this supervisor so it stops
reporting 7 **even though the physical switch is in RUN** — that is the genuinely invasive
part, and it is what a real remote start achieves only because the switch is physically OFF
and the BCM holds the relays itself.

---

## 4. Two separable sub-goals

### (A) Cluster indication only — dark dash, BCM-only, LOW risk
Make the IPC *show* remote-start mode (dark, single message) while the engine keeps running,
without claiming to hold ignition. Requires overriding the TX composer so it publishes:
- `APP_power_mode = 4` on `0x80`, and
- the matching `Ignition_Status` / `RStrtKey` values the cluster expects for RS.

Risk class = acc-fix / rke-lock (rewrite composed TX signal bytes at `FUN_0004c0ea` /
mailbox), the proven pattern in this repo. **Open question that decides feasibility:** does
the IPC go dark from the BCM's `0x80`+`0x3A0` alone, or does it also require `PwPck=8` on
`0x415` (which is PCM-sourced)? — resolved by experiment E1 below.

### (B) True takeover — BCM actually holds ignition, engine keeps running, key off
Requires defeating the `PwPck==8` gate at all three sustain machines (the four-site accept-5
edit set, `run_lock.md` §5.2.2) **and** overriding the ign-code supervisor (§3) so the BCM
stops honouring the physical RUN switch, **and** driving the ignition/accessory relays via
the state machine (not by poke — they have live drivers). This is a multi-site cave that
changes what the BCM believes about vehicle power state; downstream modules and the PCM would
still see a normal run (`PwPck=5`), so it is a *BCM-local illusion of RS*, not a real one.
High risk, and honestly may not survive contact with the other modules — validate the
premise (E1/E2) before building anything.

---

## 5. Hardware experiments to run (decide the path before any cave)

All are read-only or peek/poke on the already-flashed research build `8db67da2…`; no reflash.
Controls per `AGENTS.md` §8: `0x280` present = engine truly running; peek-acceptance first;
null window before/after; restore + re-read.

**E1 — Is the dark dash BCM-only or PCM-gated? (decides sub-goal A)**
Engine running under key. On MS-CAN, spoof/append `0x80` with the power-mode field set to the
RS value (and optionally `0x3A0 Ignition_Status`), *without* touching HS `0x280`. Watch the
cluster.
- Dash goes dark from `0x80`(+`0x3A0`) alone ⇒ sub-goal A is a clean, low-risk win.
- Dash stays lit until `0x415 PwPck=8` ⇒ the indication is PCM-gated; A also needs the PCM
  story, and the honest answer is "not BCM-only".

**E2 — Does forcing `APP_power_mode=4` publish and does the cluster react?**
Peek-poke `0x40001D85 = 4` at ≥20 Hz (it has a live driver) while capturing MS `0x80` and
watching the dash. Baseline/null first. Confirms whether the BCM's own power-mode drives the
cluster mode independently of PwPck.

**E3 — Pin-level ignition-switch trace (decides whether "ignition off" is BCM-controllable).**
To know whether the BCM *can* drop main ignition while the switch is in RUN, trace the
ignition-switch sense line(s) into the BCM MCU and the ignition/accessory relay drive
outputs. If ign-code (`0x40002E3F`) is derived from a hard-wired switch input that also
directly enables a relay in hardware, "main ignition off" is not reachable from firmware at
all. If the relays are fully firmware-driven (as the RS path implies), it is — at high risk.
*Operator to locate: which BCM connector pins are the ignition-switch RUN/ACC sense inputs,
and which pins drive the ignition/accessory power relays.*

---

## 6. Honest conclusion

- **Fully mapped.** The run↔RS boundary is one discriminator (`PwPck_D_Stat`, PCM-owned) plus
  three sustain machines that gate on it, plus a physical-ignition supervisor that owns the
  ign-code.
- **A dark-dash *indication* on a running engine (sub-goal A) is plausibly buildable BCM-only
  and low-risk — pending E1.**
- **A true "ignition drops, engine keeps running" takeover (sub-goal B) is not blocked by one
  bit;** it needs the multi-site accept-`PwPck=5` edit *and* an override of the ignition
  supervisor, and even then it is a BCM-local illusion (PCM still says normal run). Do not
  build it before E1/E2 prove the cluster/relay behaviour.
