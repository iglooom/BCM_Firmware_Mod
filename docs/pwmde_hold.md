# pwmde_hold.md — force 0x0C8 PwMdeExten = Running_Running_2 to test the AfterRun trigger

**Hypothesis (PWPCK_STATE_CHAIN.md §17, confirmed again in `hscan_holdpcm_rkestop4.log`):**
the earliest semantic change before the engine stop is `0x0C8 PwMdeExten_D_Actl` leaving
`Running_Running_2` — it leads `PwPck → 9 (AfterRun)` by a constant **~120 ms** and never fires in
steady-running negative controls. If the BCM keeps emitting `Running_Running_2`, the PCM may not
enter AfterRun and the engine keeps running. §17's tension: `PwPck 9`'s writer may be fed by the
PCM's hardware ign-sample table, in which case a CAN hold cannot stop it — this test settles which.

## Field (empirically pinned, not from DBC byte numbers)
`0x0C8` = HS-CAN TX mailbox **idx 1**, CS `0xFFFC0090`, byte5 at `CS+0x0D = 0xFFFC009D`.
Decoding `rkestop4` (census: only two values all-capture, single transition):

```
PwMdeExten_D_Actl = 0x0C8 byte5 bits[7..3] = (byte5 >> 3) & 0x1F
  Running_Running_2 = 7  -> byte5 = 0x38   (running)
  after stop        = 3  -> byte5 = 0x18
Force rule (RMW, keep low-3 = counter/UB): byte5 = (byte5 & 0x07) | 0x38
```
(Earlier scripts 31–33 keyed on byte2 — that is the alive counter, NOT the field. Corrected here.)

## Build
Combined cave shares the generic TX packer hooks `0xFC2C2`/`0xFC440` with the 0x150 suppress, so
ONE cave per packer does both edits (gate decides which):
```
if mbreg == 0xFFFC00A0 (0x150) and *(0x40011061)==1 and (*(0xFFFC00AA)&7)==6:  *(0xFFFC00AA) &= 0xF8
elif mbreg == 0xFFFC0090 (0x0C8) and *(0x40011062)==1:  *(0xFFFC009D) = (*(0xFFFC009D)&0x07)|0x38
<replay displaced OEM store>; return
```
Caves `0x11A400` / `0x11A500` (170 B each). Arm bytes: `0x40011061` sup, `0x40011062` pwmde.
`work/pwpck-bcm/35_build_pwmde_hold.py` (standalone), `36_build_combined_cave.py` (combined),
`37_build_vbf_pwmde.py`, `38_verify_pwmde.py`.

## Bench image
**Flash:** `work/pwpck-bcm/JV6T-14C094-AD_pwmde-bench.VBF`
`sha256 ca6431c81f2b8128f5cebebbd95525a15980ab059c2a8eb74a5e8a196d93ad56`
Contents: poke service + pin-141 hold (`0x40011060`) + 0x150 SHUTDOWN-suppress (`0x40011061`)
+ 0x0C8 PwMdeExten-hold (`0x40011062`).
Verified: 3 integrity layers pass; OEM diff = 11 clusters (all expected); combined cave
re-disassembles to intent with both branches + displaced replay. (`38_verify_pwmde.py` → ALL PASS.)

## Test (engine running, P + parking brake + open air)
```bash
cd BCM/Research && . .venv/bin/activate
python3 work/rs-trigger/381_poke.py accept                                    # service alive

# arm all three levers while the engine is running:
python3 work/rs-trigger/381_poke.py write --addr 0x40011060 --value 1 --width 1   # pin-141 hold
python3 work/rs-trigger/381_poke.py write --addr 0x40011061 --value 1 --width 1   # 0x150 suppress
python3 work/rs-trigger/381_poke.py write --addr 0x40011062 --value 1 --width 1   # 0x0C8 PwMdeExten=7

# then keyfob-stop / drop ignition, candump -l can0
```
Watch on the bus:
- `0x0C8` byte5 must **stay 0x38** (PwMdeExten=7) through the stop attempt (proves the hold fires).
- `0x280` PwPck: **stays running** = PwMdeExten was the lever (win); **→9** = it is NOT causal, the
  cause is the PCM hardware ign-sense and no CAN hold stops it (§17 tension resolved negative).

Release (after ign restored): poke `0x40011062=0`, `0x40011061=0`, `0x40011060=0`.

## Caveat
This is a falsifiable test of §17, not a proven fix. The value of the run is the same either way:
if the engine holds, we have the BCM-only lever; if it still stops with byte5 pinned at 0x38, we have
*ruled out* the CAN path and must target the PCM ign-sense input instead.
