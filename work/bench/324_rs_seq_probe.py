#!/usr/bin/env python3
"""RS press-sequence probe -- settle items 1/2/3 of the handover plan.

Reads `docs/native-rs-handover-plan.md` section 5 items 1-3 and
`docs/rs_seq_state_poke.md`. READ-ONLY: uses the peek service only, writes
nothing to the ECU. The peek build has no poke capability by design.

WHAT THIS ANSWERS

  Q2  validity bytes  -- do 0x400095E1 / 0x400095E2 actually reach 1 during a
                         real fob sequence? Every accepting arm of
                         APP_rs_seq_machine gates on them, and the handover
                         cave must satisfy them.
  Q3  state path      -- which states does the nibble (0x40009674>>12)&0xF
                         actually visit on a LOCK press, and does 2 self-advance
                         to 3 without a further press?
  Q1  verdict         -- does the verdict cell 0x40002F7A go to 1, and after
                         which command code?

  Plus: does FUN_000aeaee's unconditional nibble clear (rs_seq_state_poke.md
  section 3) visibly reclaim the state, and how fast?

WHY IT IS A WATCHER, NOT A SINGLE READ

Every previously wrong conclusion in this project came from sampling one cell
once (vehicle_session_1.md 8.4: a cell that is ALWAYS 1 read back as 1 and was
called a successful write; the missing control was a pre-stimulus baseline).
So this tool:

  * records a BASELINE before any stimulus (rule: a value is not a change
    until it is compared with the untriggered state);
  * samples a fixed cell SET in a round-robin loop and logs every transition
    with a timestamp, rather than a verdict;
  * runs a POSITIVE CONTROL per session (peeklib.assert_live: known-truth vs
    the owner backup, out-of-range, self-referential);
  * runs a LIVENESS control on the subject itself -- the RKE command code must
    be seen to MOVE when you press a button. If it never moves, the session is
    INCONCLUSIVE, not a negative. This is the control 8.4 lacked.

MODES

  baseline   60 s with NO fob input. Establishes what is constant on its own.
             Run this FIRST, every session.
  watch      Free-running watcher. Press buttons when it tells you.
  lock       Guided: LOCK press only. Answers Q3's first hop and Q2.
  sequence   Guided: LOCK, then RemoteStart, then RemoteStart. Answers Q1.

USAGE
  cd /home/gl/Projects/ford/BCM/Research && . .venv/bin/activate
  python3 work/bench/324_rs_seq_probe.py baseline
  python3 work/bench/324_rs_seq_probe.py lock
  python3 work/bench/324_rs_seq_probe.py sequence

PREREQUISITE -- READ THIS FIRST

This needs the `peek` service present in the BCM's flash. `docs/peek_tool.md`
section 8 says plainly: "Do not put this on a vehicle build. It is a bench
debugging instrument." Any tool that can send 0x22 on HS-CAN can then read
arbitrary memory.

The questions this probe answers are about a RUNNING ENGINE with the key
outside, which the bench cannot reproduce, so a vehicle flash is the only way
to get them -- but that is a deliberate exception to the rule above, not an
oversight. Decide it consciously, and reflash a peek-free build afterwards.

If you would rather not put peek on the car, the fallback is the CAN-only
approach: `candump` alone can see the RKE command codes on MS 0x100 and the
verdict's effect on MS 0x1A4 d0[5:4], which is weaker (it cannot see the state
nibble at all) but needs no modified firmware.

Each run appends a JSON record to work/bench/logs/rs_seq_probe_*.json and
prints a transition table. NOTHING here decides the design on its own -- pair
it with a candump per docs/peek_tool.md section 6.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from peeklib import Peeker, PeekError            # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
LOGDIR = os.path.join(ROOT, "work", "bench", "logs")

# ---------------------------------------------------------------- cell map
# Every address re-derived in docs/rs_seq_state_poke.md from the
# APP_rs_seq_machine decompile (ghidra_proj_fullflash / BCM_OwnerFlash), with
# the two struct bases the decompile establishes:
#
#     param_3 = 0x400095EC   RS block      -> p3+off
#     param_5 = 0x40002D20   RKE struct    -> p5+off
#
# Each offset below is arithmetic on those bases, not a guessed constant:
#     p3+0x88 = 0x40009674   p3+0x7F = 0x4000966B   p3+0x3C = 0x40009628
#     p5+0x82 = 0x40002DA2   p5+0x84 = 0x40002DA4   p5+0x25A = 0x40002F7A
STATE_WORD = 0x40009674     # p3+0x88, state = (word >> 12) & 0xF
RKE_CODE = 0x40002DA2     # p5+0x82, 16-bit; low nibble = enum, bit4 = 2nd press
INCOMING_FOB = 0x40002DA4     # p5+0x84
STORED_FOB = 0x4000966B     # p3+0x7F
VERDICT = 0x40002F7A     # p5+0x25A -- 1 == RS request accepted
VALID_1 = 0x400095E1     # (&UNK_ffff95e1)[param_4], run_lock.md line 1619
VALID_2 = 0x400095E2     # (&UNK_ffff95e2)[param_4]
SESSION_LATCH = 0x40003CB0     # RS session latch, bit7
RS_IGNITION = 0x40003CB1     # native-RS ignition request, bit7
IGN_CODE = 0x40002E3F     # internal ignition (7 == running under key)
PWPCK = 0x40002F5A     # 5 == Running_Running, 8 == Running_RemoteStarted
SEQ_TIMER = 0x40009628     # p3+0x3C, the +10/tick hold timer (limit at p3+0x10)

# 32-bit reads; byte cells are extracted from the containing word so one peek
# serves several fields and the loop stays fast.
WORDS = {
    "state_word": STATE_WORD,
    "rke_code": RKE_CODE & ~3,
    "fob_pair": INCOMING_FOB & ~3,
    "stored_fob": STORED_FOB & ~3,
    "verdict": VERDICT & ~3,
    "valid_pair": VALID_1 & ~3,
    "latch_pair": SESSION_LATCH & ~3,
    "ign": IGN_CODE & ~3,
    "pwpck": PWPCK & ~3,
    "seq_timer": SEQ_TIMER,
}


def byte_of(word_value, word_addr, byte_addr):
    """Extract a byte from a big-endian 32-bit read of its containing word."""
    shift = 8 * (3 - (byte_addr - word_addr))
    return (word_value >> shift) & 0xFF


def derive(raw):
    """Turn the raw word reads into the named fields we reason about."""
    out = {}
    sw = raw.get("state_word")
    if sw is not None:
        out["state"] = (sw >> 12) & 0xF
        out["state_word"] = sw
    rk = raw.get("rke_code")
    if rk is not None:
        # 16-bit field at RKE_CODE inside its containing big-endian word.
        # Offset 0 -> shift 16, offset 2 -> shift 0.
        code = (rk >> (8 * (2 - (RKE_CODE - (RKE_CODE & ~3))))) & 0xFFFF
        out["rke_code"] = code
        out["enum"] = code & 0xF
        out["bit4"] = (code >> 4) & 1
    fp = raw.get("fob_pair")
    if fp is not None:
        out["incoming_fob"] = byte_of(fp, INCOMING_FOB & ~3, INCOMING_FOB)
    sf = raw.get("stored_fob")
    if sf is not None:
        out["stored_fob"] = byte_of(sf, STORED_FOB & ~3, STORED_FOB)
    vd = raw.get("verdict")
    if vd is not None:
        out["verdict"] = byte_of(vd, VERDICT & ~3, VERDICT)
    vp = raw.get("valid_pair")
    if vp is not None:
        out["valid_1"] = byte_of(vp, VALID_1 & ~3, VALID_1)
        out["valid_2"] = byte_of(vp, VALID_1 & ~3, VALID_2)
    lp = raw.get("latch_pair")
    if lp is not None:
        out["session_latch"] = byte_of(lp, SESSION_LATCH & ~3, SESSION_LATCH)
        out["rs_ignition"] = byte_of(lp, SESSION_LATCH & ~3, RS_IGNITION)
    ig = raw.get("ign")
    if ig is not None:
        out["ign_code"] = byte_of(ig, IGN_CODE & ~3, IGN_CODE)
    pw = raw.get("pwpck")
    if pw is not None:
        out["pwpck"] = byte_of(pw, PWPCK & ~3, PWPCK)
    st = raw.get("seq_timer")
    if st is not None:
        out["seq_timer"] = st
    return out


WATCH_ORDER = ["state", "enum", "bit4", "rke_code", "incoming_fob",
               "stored_fob", "verdict", "valid_1", "valid_2",
               "session_latch", "rs_ignition", "ign_code", "pwpck"]

# ------------------------------------------------------------ sampling rate
# Each peek read is one UDS round trip. The full WORDS set is 10 reads per
# loop, so the loop rate is roughly one tenth of the peek rate.
#
# THIS MATTERS: vehicle_session_1.md line 610 measured the validity flag
# 0x400095E1 returning to 0x00 "within 10 ms". A 10-cell loop cannot see a
# 10 ms pulse -- it will miss it almost every time, and the miss will look
# exactly like "the flag never rose". That is an instrument limit, NOT a
# finding about the firmware (AGENTS.md rule 27).
#
# FOCUS sets trade breadth for rate. Use "fast" when the question is about
# the validity flags; use the full set when the question is the state path.
FOCUS = {
    "full": list(WORDS),
    # 3 reads/loop: the state path plus the short-lived validity pair.
    "fast": ["state_word", "valid_pair", "verdict"],
    # 2 reads/loop: highest rate, validity only.
    "flags": ["valid_pair", "state_word"],
}


def sample(p, fields=None):
    raw = {}
    for name in (fields or WORDS):
        try:
            raw[name] = p.read32(WORDS[name])
        except PeekError:
            raw[name] = None
    return derive(raw)


def run(p, seconds, label, quiet=False, fields=None):
    """Sample in a loop; return (events, samples, first, last)."""
    events, n = [], 0
    prev, first = None, None
    t0 = time.time()
    while time.time() - t0 < seconds:
        cur = sample(p, fields)
        n += 1
        if first is None:
            first = dict(cur)
        if prev is not None:
            for k in WATCH_ORDER:
                if k in cur and k in prev and cur[k] != prev[k]:
                    ev = {"t": round(time.time() - t0, 3), "field": k,
                          "from": prev[k], "to": cur[k]}
                    events.append(ev)
                    if not quiet:
                        print("   t=%7.3f  %-13s %s -> %s"
                              % (ev["t"], k,
                                 fmt(k, ev["from"]), fmt(k, ev["to"])))
        prev = cur
    if n:
        print("      [%s: %d samples, %.1f loops/s]" % (label, n, n / seconds))
    return events, n, first, prev


def fmt(field, value):
    if value is None:
        return "?"
    if field in ("rke_code",):
        return "0x%04X" % value
    if field in ("state", "enum", "bit4"):
        return str(value)
    return "0x%02X" % value


def show_state(title, s):
    print("  %s:" % title)
    for k in WATCH_ORDER:
        if k in s:
            print("     %-14s %s" % (k, fmt(k, s[k])))


def liveness_control(p, seconds=25):
    """The control 8.4 lacked: prove the subject cells can be seen to MOVE.

    Requires the operator to press any fob button. If nothing moves, every
    later null in this session is INCONCLUSIVE, not a negative.
    """
    print("\n== LIVENESS CONTROL ==")
    print("   Press ANY fob button a few times within %d s." % seconds)
    print("   (Watching the RKE command code for movement.)")
    events, n, first, last = run(p, seconds, "liveness", quiet=True)
    moved = sorted({e["field"] for e in events})
    print("   %d samples, fields that moved: %s"
          % (n, ", ".join(moved) if moved else "NONE"))
    live = any(e["field"] in ("rke_code", "enum", "incoming_fob")
               for e in events)
    if live:
        print("   CONTROL PASSED -- the RKE path is observable from peek.")
    else:
        print("   CONTROL FAILED -- no RKE movement seen.")
        print("   => Any 'nothing happened' result this session is")
        print("      INCONCLUSIVE, not a negative (AGENTS.md rule 27).")
    return live


def save(name, payload):
    os.makedirs(LOGDIR, exist_ok=True)
    path = os.path.join(LOGDIR, "rs_seq_probe_%s_%s.json"
                        % (name, time.strftime("%Y%m%dT%H%M%S")))
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=1)
    print("\nsaved %s" % path)
    return path


def summarize(events):
    states = [e for e in events if e["field"] == "state"]
    print("\n== STATE PATH ==")
    if not states:
        print("   the state nibble never changed")
    else:
        path = " -> ".join([str(states[0]["from"])] + [str(e["to"]) for e in states])
        print("   %s" % path)
        for e in states:
            print("     t=%7.3f  %d -> %d" % (e["t"], e["from"], e["to"]))

    verdicts = [e for e in events if e["field"] == "verdict" and e["to"] == 1]
    print("\n== Q1 VERDICT ==")
    if verdicts:
        print("   verdict reached 1 at t=%.3f  <== the handover trigger fired"
              % verdicts[0]["t"])
    else:
        print("   verdict never reached 1 in this window")

    print("\n== Q2 VALIDITY BYTES ==")
    for cell in ("valid_1", "valid_2"):
        hits = [e for e in events if e["field"] == cell and e["to"] == 1]
        if hits:
            print("   %s reached 1 %d time(s), first at t=%.3f"
                  % (cell, len(hits), hits[0]["t"]))
        else:
            print("   %s never reached 1 in this window" % cell)

    print("\n== Q3 SELF-ADVANCE ==")
    pairs = list(zip(states, states[1:]))
    auto = [(a, b) for a, b in pairs if a["to"] == 2 and b["to"] == 3]
    if auto:
        for a, b in auto:
            print("   2 -> 3 observed, %.3f s after entering 2"
                  % (b["t"] - a["t"]))
        print("   Compare against the command trace to see whether a press")
        print("   was present; case 2 does not test the enum.")
    else:
        print("   no 2 -> 3 transition captured in this window")


def mode_baseline(p):
    print("\n== BASELINE -- DO NOT TOUCH THE FOB OR THE CAR ==")
    print("   60 s. Establishes what moves on its own, so a later change")
    print("   can be attributed to the stimulus rather than assumed.")
    events, n, first, last = run(p, 60, "baseline")
    show_state("\n  initial", first)
    print("\n  %d samples, %d spontaneous transitions" % (n, len(events)))
    if events:
        print("  NOTE: these cells move WITHOUT input. Any identical change")
        print("        after a press is not evidence on its own.")
    save("baseline", {"mode": "baseline", "samples": n,
                      "initial": first, "final": last, "events": events})


def mode_lock(p):
    if not liveness_control(p):
        print("\nAborting: fix the control before recording a result.")
        return
    print("\n== LOCK PRESS ==")
    print("   Engine RUNNING under the key, key OUTSIDE, selector in PARK.")
    print("   Press LOCK ONCE when the countdown ends, then keep still.")
    for i in (3, 2, 1):
        print("   %d..." % i)
        time.sleep(1)
    print("   PRESS LOCK NOW -- recording 40 s")
    events, n, first, last = run(p, 40, "lock")
    show_state("\n  final", last)
    print("\n  %d samples" % n)
    summarize(events)
    save("lock", {"mode": "lock", "samples": n, "initial": first,
                  "final": last, "events": events})


def mode_sequence(p):
    if not liveness_control(p):
        print("\nAborting: fix the control before recording a result.")
        return
    print("\n== FULL SEQUENCE: LOCK, then REMOTE START x2 ==")
    print("   This is the OEM sequence the handover build intends to")
    print("   synthesize. Recording 70 s; follow the prompts.")
    print("\n   Engine RUNNING, key OUTSIDE, selector in PARK.")
    for i in (3, 2, 1):
        print("   %d..." % i)
        time.sleep(1)

    print("\n   [1/3] PRESS LOCK NOW")
    e1, n1, f1, l1 = run(p, 20, "lock")
    print("\n   [2/3] PRESS REMOTE START NOW (1st)")
    e2, n2, _f2, l2 = run(p, 20, "rs1")
    print("\n   [3/3] PRESS REMOTE START AGAIN (2nd)")
    e3, n3, _f3, l3 = run(p, 30, "rs2")

    for ev in e2:
        ev["t"] += 20
    for ev in e3:
        ev["t"] += 40
    events = e1 + e2 + e3
    show_state("\n  final", l3)
    print("\n  %d samples total" % (n1 + n2 + n3))
    summarize(events)
    print("\n== WHAT THIS DOES AND DOES NOT SHOW ==")
    print("  Shows: the OEM state path, the command codes at each hop, and")
    print("         whether the verdict fires. That is items 1-3 of the plan.")
    print("  Does NOT show: that a SYNTHETIC command published from a cave")
    print("         is treated identically to a real RF press. Only the")
    print("         built firmware can test that.")
    save("sequence", {"mode": "sequence", "samples": n1 + n2 + n3,
                      "initial": f1, "final": l3, "events": events})


def mode_ignoff(p):
    """The decisive test: does native RS work from a JUST-STOPPED engine?

    This is item 6 of docs/native-rs-handover-plan.md section 5, and no
    capture in this repo covers it. The whole handover design assumes that
    after our synthesized LOCK the engine dies at ignition-off and native
    remote start can then restart it. If the firmware refuses an RS request
    shortly after a key-off, the design fails at its last step and no amount
    of cave work fixes it.

    Nothing is synthesized here -- this is the OEM sequence performed by hand,
    which is exactly what the firmware will be asked to do later.
    """
    if not liveness_control(p):
        print("\nAborting: fix the control before recording a result.")
        return
    print("\n== IGNITION-OFF -> NATIVE REMOTE START ==")
    print("   This measures whether the OEM will remote-start an engine that")
    print("   has just been shut off. It is the step the handover build")
    print("   depends on and the one with NO existing capture.")
    print("\n   Do this by hand, in order:")
    print("     1. engine running, selector in PARK, parking brake set")
    print("     2. key OFF, take the key OUTSIDE the car, close the door")
    print("     3. press LOCK once")
    print("     4. press REMOTE START (twice if the car needs two presses)")
    print("\n   Recording 90 s from the countdown. Follow at your own pace;")
    print("   the timestamps are what matter, not hitting a cue exactly.")
    for i in (3, 2, 1):
        print("   %d..." % i)
        time.sleep(1)
    print("   RECORDING -- go")
    events, n, first, last = run(p, 90, "ignoff")
    show_state("\n  final", last)
    print("\n  %d samples" % n)
    summarize(events)

    ign = [e for e in events if e["field"] == "ign_code"]
    rsi = [e for e in events if e["field"] == "rs_ignition"]
    pw = [e for e in events if e["field"] == "pwpck" and e["to"] == 8]
    print("\n== DID NATIVE RS ACTUALLY RUN? ==")
    if ign:
        path = " -> ".join([fmt("ign_code", ign[0]["from"])] +
                           [fmt("ign_code", e["to"]) for e in ign])
        print("   internal ignition moved: %s" % path)
    if rsi:
        print("   RS ignition request (0x40003CB1) moved %d time(s)" % len(rsi))
    if pw:
        print("   PwPck reached 8 (Running_RemoteStarted) at t=%.3f"
              % pw[0]["t"])
        print("   => the PCM itself confirms a genuine remote start")
    else:
        print("   PwPck never reached 8 -- no PCM-confirmed remote start")
        print("      in this window. If the engine visibly started anyway,")
        print("      say so: that would contradict the 0x415 enum mapping.")
    save("ignoff", {"mode": "ignoff", "samples": n, "initial": first,
                    "final": last, "events": events})


def mode_flags(p):
    """High-rate watch of the short-lived validity flags only.

    vehicle_session_1.md measured 0x400095E1 returning to 0 within 10 ms. The
    full 10-cell loop cannot resolve that. This samples 2 cells per loop for
    the best rate the peek service allows, so a null here is worth more than
    a null in the wide modes -- though still not proof (see the printed note).
    """
    if not liveness_control(p):
        print("\nAborting: fix the control before recording a result.")
        return
    print("\n== HIGH-RATE VALIDITY-FLAG WATCH ==")
    print("   2 cells per loop. Press LOCK, then REMOTE START, repeatedly")
    print("   for 60 s. We are looking for 0x400095E1/E2 reaching 1 at all.")
    for i in (3, 2, 1):
        print("   %d..." % i)
        time.sleep(1)
    print("   GO -- press LOCK / REMOTE START repeatedly")
    events, n, first, last = run(p, 60, "flags", fields=FOCUS["flags"])
    print("\n  %d samples" % n)
    v1 = [e for e in events if e["field"] == "valid_1" and e["to"] == 1]
    v2 = [e for e in events if e["field"] == "valid_2" and e["to"] == 1]
    print("\n== Q2 RESULT ==")
    print("   valid_1 (0x400095E1) reached 1: %d time(s)" % len(v1))
    print("   valid_2 (0x400095E2) reached 1: %d time(s)" % len(v2))
    if not v1 and not v2:
        print("\n   ⚠ NOT A NEGATIVE. The flag was measured elsewhere to last")
        print("     ~10 ms; at this loop rate a miss is the expected outcome")
        print("     even if the flag rises every press. Treat as INCONCLUSIVE")
        print("     unless the state nibble ALSO never moved -- which would")
        print("     mean the presses were not reaching the machine at all.")
    save("flags", {"mode": "flags", "samples": n, "initial": first,
                   "final": last, "events": events})


def mode_watch(p):
    print("\n== FREE WATCH -- press whatever you like, Ctrl-C to stop ==")
    try:
        while True:
            run(p, 10, "watch")
    except KeyboardInterrupt:
        print("\nstopped")


MODES = {"baseline": mode_baseline, "lock": mode_lock,
         "sequence": mode_sequence, "ignoff": mode_ignoff,
         "flags": mode_flags, "watch": mode_watch}


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "baseline"
    if mode not in MODES:
        print("usage: %s {%s}" % (sys.argv[0], "|".join(MODES)))
        return 2
    print("RS press-sequence probe -- READ-ONLY (peek service)")
    print("cells: state_word=0x%08X rke=0x%08X verdict=0x%08X"
          % (STATE_WORD, RKE_CODE, VERDICT))
    with Peeker() as p:
        print("\nwaking BCM...")
        p.wake()
        print("\n== PEEK SERVICE CONTROLS (mandatory) ==")
        try:
            p.assert_live()
        except PeekError as exc:
            print("   CONTROL FAILED: %s" % exc)
            print("   => believe nothing this session returns")
            return 1
        print("   peek rate: %.1f Hz" % p.rate(n=20))
        MODES[mode](p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
