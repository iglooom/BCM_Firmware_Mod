# RS interior-mode cave — complete recipe (PROVEN via sim 60)

Engine keeps running (HS-CAN untouched); MS-CAN interior shows genuine RS: dark
cluster + RS banner + audio off. Minimal set confirmed on the vehicle:
**door pulse on 0x3A + RS on {0x80, 0x295, 0x2A0, 0x3A0, 0x415}**.

## Entry choreography (IPC is edge-latched: needs dark -> door -> RS)

| phase | what | frames/bytes |
|---|---|---|
| P1 DARK | ign-off appearance -> IPC goodbye -> dark | 0x80, 0x295, 0x2A0, 0x3A0, 0x415 -> DARK values |
| P2 DOOR-OPEN | driver-door-ajar pulse (also kills audio) | 0x3A d0 A2->A0, d1 83->03 |
| P3 DOOR-CLOSE | door shut ("driver left") | 0x3A back to A2/83 |
| P4 RS HOLD | assert RS state -> banner | the 5 frames -> RS values |

0x3A door via cell 0x40002E45 is CLEAN (banner, NO puddle lamp). The lamp is
0x1B0 (cells E4C/E44/E47) — do NOT touch it.

## Exact frame values (MS-CAN, wire bytes d0..d7)

```
frame  NORMAL(ign-on)     DARK(ign-off)      RS(banner)         touch bytes
0x80   7703063FD9060000   7703013ED9010002   7783003FD9000002   1,2,3,4,5,7
0x295  000064070F612412   000000010F61000C   000064070F61000C   2,3,6,7
0x2A0  06A000001E548076   06A000001E4C807F   06A000001E4D8074   0,4,5,7
0x3A0  4100000000000000   1100000000000000   1100000000000000   0  (d0 4->1)
0x415  00C01A217C002C00   00C01A217C001C00   00C019F67C008C00   2,3,4,6
0x3A   A283000080000000   A283000000000000(closed)  door-OPEN=A003000000000000
```

Notes:
- 0x3A0 d0: hi-nibble Run(4)->Off(1); low nibble kept.
- 0x415 RS d2/d3/d4/d6 differ; d3 is steering-torque (live) but the RS capture is
  steady — forcing it is acceptable while parked in RS.
- DARK values captured from candump-2026-09-16_202837.log (real ign-off+door);
  RS from candump-193129_BCM_only.log; NORMAL from candump-2026-09-16_185603.log.

## Cave design (RS_Force_Mode sequencer on CAN1 walker 0xFC440)

Hook the periodic TX walker FUN_000FC2F6 @ 0xFC440 (mbreg r29 = mailbox CS), same
hook as rke-lock/msrs. Scratch RAM:
- arm word    0x40011080 == magic (default-off, reversible)
- phase/frame counter (e.g. 0x40011084 dword): increment ONCE per bus cycle by
  counting only when r29 == 0x80 CS (0xFFFC40D0), so it ticks ~every 60 ms.

Phase from counter (tunable; ~60 ms/tick):
- P1 DARK   ticks   0..80   (~5 s: let IPC finish goodbye)
- P2 OPEN   ticks  80..95   (~0.9 s)
- P3 CLOSE  ticks  95..110  (~0.9 s)
- P4 RS     ticks 110..     (hold)

On each walker call, if armed, switch on r29 (the mailbox CS) and write that
frame's phase-appropriate bytes:
- CS 0xFFFC40D0 (0x80),  0xFFFC4220 (0x295), 0xFFFC4230 (0x2A0),
  0xFFFC42C0 (0x3A0), 0xFFFC4300 (0x415): P1/P4 -> DARK/RS bytes; P2/P3 -> DARK.
- CS 0xFFFC40B0 (0x3A):  P2 -> door-open (d0=A0,d1=03); else pass (A2/83).
  (0x3A = CAN1 mb? -> CS = 0xFFFC4000+0x80+mb*0x10; verify mb from can_id_map.)
Disarm (arm != magic) -> pass-through -> normal interior. BCM reset -> off.

## CS addresses (CAN1 base 0xFFFC4000, CS = base + 0x80 + mb*0x10)
- 0x80  mb5  -> 0xFFFC40D0 ; d0 at CS+8, dN at 0x8+N(r29)
- 0x295 mb26 -> 0xFFFC4220
- 0x2A0 mb27 -> 0xFFFC4230
- 0x3A0 mb36 -> 0xFFFC42C0
- 0x415 mb40 -> 0xFFFC4300
- 0x3A  mb?  -> derive from can_id_map (filter-list position)

## Tools
- work/run_to_rs/60_door_isolate.py — phase sim (proved the recipe)
- work/run_to_rs/59_sim_replay_then_rs.py — full-replay sim
- dark_state_frames.json, rs_banner_frames.json — captured tables


## BUILD: rsseq cave (work/run_to_rs/61_build_rsseq.py) — SHIPPED into harness VBF
Supersedes msrs (same walker hook 0xFC440). RS_Force_Mode 2-phase sequencer:
  P1 (counter 0..4, ~300ms): DARK bytes on 0x80/295/2A0/3A0/415 + door-OPEN on 0x3A
  P2 (counter>=5): RS bytes on the 5 frames; 0x3A pass-through (real BCM door-close)
  Counter 0x40011084 ticks once/cycle on 0x80 pass; disarm resets it -> fresh seq.
  Arm word 0x40011080 == 0x5A5AA5A5 (default OFF, reversible; BCM reset -> OFF).
Cave 0x11B300 (646B), hook 0xFC440, ret 0xFC444. Engine untouched (HS-CAN clean).
VBF sha 343c71fe9f318ac039ed2ddaf89cd5e92e02b8b82ea885abc1f4291e85719eb2.
TEST (engine running, P, brake): poke32 0x40011080=0x5A5AA5A5 -> IPC goodbye ->
dark -> RS banner + audio off, engine keeps running. Disarm poke32 0x40011080=0.


## ✅ CONFIRMED ON VEHICLE — WORKS PERFECT
rsseq cave (VBF sha 343c71fe9f318ac039ed2ddaf89cd5e92e02b8b82ea885abc1f4291e85719eb2)
tested engine-running: arm poke32 0x40011080=0x5A5AA5A5 -> IPC goodbye animation
-> dark cluster + RS banner + audio OFF, engine keeps running (HS-CAN untouched).
Disarm poke32 0x40011080=0 -> normal interior restored. N=5 (~300ms P1) sufficient.
This is the DONE, shippable RS-interior feature: dark dash + silent audio +
RS banner with the engine alive, purely from BCM MS-CAN TX editing.
