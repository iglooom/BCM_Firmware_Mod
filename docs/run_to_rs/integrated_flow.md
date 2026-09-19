# Integrated flow: acc-fix + rke-lock + RS-interior

One combined image. All three features share the two TX-walker hooks; the RS
sequencer is chained after the rke-lock body. Fob-LOCK (engine running, key
outside) puts the interior into a pseudo remote-start: dark cluster + RS banner +
audio off + doors locked + mirrors folded, **engine keeps running**. Opening the
driver door exits back to normal.

> Status headline is at the bottom (`✅ v4 CONFIRMED ON VEHICLE`); the version
> notes below it are the running changelog. This header block reflects the CURRENT
> (v4) build. See **Open items** for the one known imperfection (mirror unfold).

## Current artifact (v4, on-vehicle confirmed)
`work/rke-lock-rs/JV6T-14C094-AD_accfix-rkelock-rs.VBF`
sha256 `00c021993ad9eed61d7bc92ac136d989edb9deae746a615ca5d2d577405e4c6b`
Source = stock `JV6T-14C094-AD.VBF` (clean OEM). Verify 11/11, OEM-diff 0 unexpected.

Build pipeline:
- `work/rke-lock-rs/build_integrated_v2.py` — caves, Ghidra VLE round-trip -> `patch_blobs.json`
- `work/rke-lock-rs/build_vbf.py` — byte-guard stock + repair sum8/CRC16/CRC32
- `work/rke-lock-rs/verify.py` — §I checks (re-disasm, hook dests, OEM diff), 11/11

## Cave layout
| hook | cave | contents |
|---|---|---|
| 0xFC2C2 (single-frame packer, mbreg r10) | CAVE1 0x117100 (278B) | acc-fix + displaced tail |
| 0xFC440 (walker, mbreg r29) | CAVE2 0x117400 (448B) | acc-fix + rke-lock(+RS arm-set) -> `e_b RSSEQ` |
|  | RSSEQ 0x11C000 (872B) | RS sequencer + exits + displaced tail (se_extzh r7; se_sth r7,0x0(r29)) -> 0xFC444 |

CAVE2 does the stwu + save r0/r3/r4; RSSEQ does the restore + displaced + return.
The acc-fix / rke-lock bodies are byte-identical to the shipped rke-lock except the
appended RS arm-set and the relocated terminal branch (tail moved into RSSEQ).
CAVE1 carries acc-fix only (RS frames all go through the walker, never the
single-frame packer).

## Behaviour (v4)
- **ARM = fob LOCK with ignition on.** At the rke-lock lock-FIRE point (rising-edge
  fob LOCK 0x100 d7.0 + key-outside 0x100 d1.7 + ign==Run via 0x3A0), the cave sets
  RS arm word `0x40011080 = 0x5A5AA5A5`, resets the counter, and clears `LOCKED_SEEN`.
  Order matters: **arm only here — the lock strobe is deferred to P2** so it cannot
  collide with the P1 fake-door-open (that collision made the BCM refuse the lock in v1).
- **SEQUENCE (RSSEQ):** counter `0x40011084` ticks once/cycle (on the 0x80 mailbox
  pass, capped 0xC8).
  - **P1 (counter 0..4, ~300ms):** DARK bytes on 0x80/295/2A0/3A0/415 + driver-door
    **OPEN** forced on 0x3A (d0=A0, d1=03). IPC sees ign-off + door -> plays goodbye.
  - **P2 (counter >=5):** RS bytes on the 5 frames; **fire lock strobe** on 0x3A
    (d3=01) so the doors lock AFTER the door pulse ended (door reads closed -> lock
    sticks; DDM auto-folds mirrors). Then 0x3A pass-through. IPC settles dark -> shows
    **RS banner**, audio off. Engine keeps running (HS-CAN untouched throughout).
- **EXIT — two independent escapes, both read cells we never write:**
  1. **DDM door-latch (primary).** 0x30 is RX from the DDM; `DDoorLatchStatus` lands
     in the decoded RX image at RAM `0x40000931`, bit3 (0x08): **1=latched/locked,
     0=unlatched/open** (2-bit enum, not a door-ajar flag). Edge-gated with
     `LOCKED_SEEN` (`0x40011089`): P2 sees latch==1 -> set LOCKED_SEEN; latch==0 AND
     LOCKED_SEEN==1 -> the door was locked and then genuinely opened -> disarm +
     reset. This only fires on the lock(1)->open(0) edge, never on our own lock.
  2. **Ignition-off backup (failsafe).** Every walker pass while armed reads internal
     `ign_code_status` `0x40002E3F`; engine running = 6/7, button-off / engine-stop
     -> <6 -> disarm + reset. Pressing start/stop ALWAYS breaks out (no BCM reset).
- **DISARM anytime:** poke32 `0x40011080=0`, or BCM reset. Counter + LOCKED_SEEN
  auto-reset on disarm so each arm replays the sequence fresh.

## Scratch RAM (no conflicts)
- rke-lock: `0x40011000` (RES latch), `0x40011001` (L2 press latch), `0x40011002` (L3 supp)
- RS:       `0x40011080` (arm word=magic 0x5A5AA5A5), `0x40011084` (phase counter dword),
            `0x40011088` (lock-strobe countdown), `0x40011089` (LOCKED_SEEN edge flag)

## RS frame edits (MS-CAN, dN at 0x8+N(r29)); CS = 0xFFFC4000 + 0x80 + mb*0x10
- 0x80  mb5  CS FFFC40D0 : P1 d1=03 d2=01 d3=3E d4=D9 d5=01 d7=02 ; P2 d1=83 d2=00 d3=3F d5=00
- 0x295 mb26 CS FFFC4220 : P1 d2=00 d3=00 d6=00 d7=0C ; P2 d2=64 d3=07
- 0x2A0 mb27 CS FFFC4230 : P1 d0=06 d4=1E d5=4C d7=7F ; P2 d5=4D d7=74
- 0x3A0 mb36 CS FFFC42C0 : d0=11 (ign Run->Off) both phases
- 0x415 mb40 CS FFFC4300 : P1 d2=1A d3=21 d4=7C d6=1C ; P2 d2=19 d3=F6 d6=8C
- 0x3A  mb1  CS FFFC4090 : P1 d0=A0 d1=03 (door open) ; P2 d3=01 lock strobe, then pass-through
- 0x30 (RX, mb50, image 0x40000931 d7) — READ-ONLY exit latch (DDoorLatchStatus bit3)

## Read-only cells (escapes / gates the cave never writes)
- `0x40000931` bit3 — DDM DDoorLatchStatus (0x30 RX image): 1=locked, 0=open
- `0x40002E3F` — internal ign_code_status: engine 6/7, off <6
- `0x40000918` d7.0 fob LOCK, d1.7 key-outside (0x100 RX image, rke-lock gate)
- `0xFFFC42C8` — 0x3A0 d0 image, read for ign==Run at ARM time (before P2 forces it)

## On-vehicle test (engine running, in P, parking brake)
1. Fob **LOCK** -> doors lock + mirrors fold + dash goes dark + RS banner + audio off,
   engine still running, and **holds** (no false exit).
2. Open driver door -> interior returns to normal (DDM-latch edge exit).
3. Failsafe: press start/stop (engine off) -> cave auto-disarms.

Confirmed clean cycle in hscan/mscan_rkelock3.log: fob-lock @7.78s -> RS; lock strobe
@8.03s; latch 0->1 @8.16s; RS held ~79s; latch 1->0 (door) @87.12s; RS exit -> ign 7
@87.16s.

## Open items
- **Mirror does not UNFOLD on exit.** `PassMirrorCmd` (0x30 d6 bits5-7, 3-bit enum:
  5=Fold, 6=Unfold) is sent by the **DDM**, not the BCM — it is a momentary actuator
  pulse, not a level. The DDM folds on LOCK and unfolds on UNLOCK. Our exit disarms RS
  but never sends an unlock, so the DDM never emits the unfold pulse and the mirrors
  stay folded. In mscan_rkelock3 the DDM mirror bit did clear on exit (0x30 d6 A1->81)
  but the physical mirror stayed folded — confirming fold/unfold are pulse-triggered by
  the lock/unlock event, not by the level.
  - **Fix options (decision pending):** (a) on exit also send an UNLOCK strobe on 0x3A
    -> doors unlock AND DDM auto-unfolds (natural, since you're getting in); (b) leave
    it — mirrors unfold when you unlock manually. This intersects the earlier
    "leave locks as-is on exit" choice, so it needs an explicit call.
- **Key-in-cabin gate on exit (feature #4) not yet added.** Exit currently fires on any
  driver-door-open; the intended hardened behaviour verifies the key is inside before
  returning to normal.

## Changelog (oldest first below)

### v2 — FIXED order (lock-vs-door collision + wrong exit bit)
Bugs from mscan_rkelock.log: (1) lock fired at the SAME frame P1 forced door-open
(d0=A0) -> BCM saw door-ajar+lock -> refused/reversed the lock. (2) exit read d1
bit7 but the REAL driver-door-ajar is 0x3A d0 bit5 (A2=closed -> 82=open) -> exit
never fired.
v2 order (user-specified): GATE (ign-on + key-out + fob-LOCK rising edge) -> ARM
only (NO lock yet) -> P1 (N=5, ~300ms: ign-off dark + force door-OPEN on 0x3A) ->
P2 (RS bytes; FIRE lock strobe d3=01 for 4 frames, then pass-through). Lock fires
AFTER the door pulse so it sticks. VBF sha
324c18179fd1be6cadbe98b49c88ac67bdccd2ef975a1842cef1960ebd75d279. Verify 11/11.

### v3 — ignition-off BACKUP escape (mscan_rkelock1.log)
Door-exit failed AND user got stuck (ign-cycle didnt help, needed BCM reset).
0x3A d0 bit5 NEVER cleared in engine-running RS (the 202837 d0-bit5=door reading
was an ENGINE-OFF state; in RS the door propagates differently). Added PRIMARY
escape: read internal ign_code_status 0x40002E3F (<6 -> disarm) so start/stop
always breaks out. VBF sha 9c8faa8d0fd62b42cfefcb46ed150214ac233c373f3caa9cde5da85f811f913b.

### v3 final — DDM door-latch exit (user tip)
0x30 DDM_m_FrP00 DDoorLatchStatus tracks the door reliably even in engine-running
RS (unlike BCM 0x3A rebroadcast). 0x30 is RX (mb50), copymask 0xE0 -> d5/d6/d7 in
RAM; d7 = image 0x40000931. EXIT reads it + ign-off backup. VBF sha
476922064b55fb3bac76fb03ce3a1132d28b88ce04319d82f63fb6e8779c62a3.

### v4 — door-latch polarity + edge fix (mscan_rkelock2.log)
v3 exited immediately: DDoorLatchStatus is a 2-bit ENUM (bits3-4), bit3: 1=LATCHED/
locked, 0=unlatched/open — and 0 before lock too, so our lock strobe drove it 0->1
and v3 misread that as "open". v4: LOCKED_SEEN scratch 0x40011089 (cleared on arm);
P2 latch==1 -> set LOCKED_SEEN; latch==0 AND LOCKED_SEEN -> real door open -> disarm.
Only fires on lock(1)->open(0) edge. VBF sha
00c021993ad9eed61d7bc92ac136d989edb9deae746a615ca5d2d577405e4c6b. Verify 11/11.

### ✅ v4 CONFIRMED ON VEHICLE (hscan/mscan_rkelock3.log)
Clean full cycle: 7.78s fob-lock -> RS engages; 8.03s lock strobe; 8.16s latch 0->1
(locked, LOCKED_SEEN set); RS HELD ~79s stable (no false exit); 87.12s latch 1->0
(real door open); 87.16s RS exits -> ign 7 (normal restored). Entry + lock +
mirror-fold + hold + edge-gated door-exit all correct. ign-off backup present.
Remaining imperfection: mirror does not unfold on exit (see Open items).
