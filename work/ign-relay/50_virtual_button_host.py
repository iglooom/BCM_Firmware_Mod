#!/usr/bin/env python3
"""Host trigger for V2's bounded virtual Start/Stop-button pulse."""
import argparse
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "work", "bench"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod


common = load("virtual_button_common", os.path.join(HERE, "virtual_button_common.py"))
poke = load("poke381_v2", os.path.join(ROOT, "work", "rs-trigger", "381_poke.py"))
from peeklib import Peeker  # noqa: E402


class ControlError(RuntimeError):
    pass


class Controller:
    def __init__(self, peeker, poker):
        self.p, self.pk = peeker, poker

    def u16(self, addr):
        return int.from_bytes(self.p.read(addr)[:2], "big")

    def status(self):
        return {"arm": self.p.read32(common.TEST_ARM),
                "mode": self.p.readb(common.TEST_MODE_REQ),
                "latch_seen": self.p.readb(common.LATCH_HOOK_SEEN),
                "button_seen": self.p.readb(common.BUTTON_HOOK_SEEN),
                "expired": self.p.readb(common.PULSE_EXPIRED),
                "ticks": self.u16(common.PULSE_TICKS),
                "ign": self.p.readb(common.IGN_CODE),
                "phase": self.p.readb(common.IGN_PHASE_SELECTOR),
                "real_button": self.p.readb(common.REAL_BUTTON_VALUE),
                "latch_state": self.p.readb(common.LATCH_SERVICE_STATE),
                "ign_cache": self.p.readb(common.LATCH_IGN_CACHE),
                "fuel_cache": self.p.readb(common.LATCH_FUEL_CACHE)}

    @staticmethod
    def ready(s):
        return (s["arm"] == common.MAGIC and s["latch_seen"] == 1 and
                s["button_seen"] == 1 and s["latch_state"] == 0 and
                s["ign_cache"] == 1 and s["fuel_cache"] == 1)

    def wait(self, pred, what, timeout=4.0):
        end = time.monotonic() + timeout
        while True:
            s = self.status()
            if pred(s): return s
            if time.monotonic() >= end:
                raise ControlError("timeout waiting for %s; %s" % (what, fmt(s)))
            time.sleep(0.03)

    def hold(self):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.pk.poke32(common.TEST_ARM, common.MAGIC)
        return self.wait(self.ready, "both hooks and latch caches")

    def pulse(self, target_off, trigger_only=False):
        s = self.status()
        if not self.ready(s):
            raise ControlError("holds/hooks not ready: " + fmt(s))
        if target_off and s["ign"] < 6:
            raise ControlError("ignition already below Run")
        if not target_off and s["ign"] >= 6:
            raise ControlError("ignition already Run")
        # Explicit zero phase clears the one-shot expiry before every pulse.
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.wait(lambda x: x["expired"] == 0 and x["ticks"] == 0,
                  "pulse re-arm")
        self.pk.poke8(common.TEST_MODE_REQ, 1)
        if trigger_only:
            return self.status()
        pred = (lambda x: x["ign"] < 6) if target_off else (lambda x: x["ign"] >= 6)
        transitioned = self.wait(pred, "ignition transition", 4.0)
        self.wait(lambda x: x["expired"] == 1, "20-tick pulse expiry", 3.0)
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.wait(lambda x: x["expired"] == 0 and x["ticks"] == 0,
                  "pulse re-arm after transition")
        return transitioned

    def release(self, force=False):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        s = self.status()
        if s["ign"] < 6 and not force:
            raise ControlError("refusing to release output holds while ignition is Off; "
                               "use 'on' first or --force")
        self.pk.poke32(common.TEST_ARM, 0)
        return s


def fmt(s):
    return ("arm=0x{arm:08X} mode={mode} latch_seen={latch_seen} "
            "button_seen={button_seen} expired={expired} ticks={ticks} "
            "ign={ign} phase={phase} real_button={real_button} latch_state={latch_state} "
            "cache={ign_cache},{fuel_cache}").format(**s)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["status", "watch", "hold", "off", "release"])
    ap.add_argument("--iface", default="can0")
    ap.add_argument("--seconds", type=float, default=8.0,
                    help="duration for 'watch'")
    ap.add_argument("--trigger-only", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    with Peeker(iface=a.iface) as p:
        p.assert_live()
        ctl = Controller(p, poke.Poker(p))
        if a.command == "status": print(fmt(ctl.status()))
        elif a.command == "watch":
            print("Watching decoded button 0x%08X, phase 0x%08X and ign_code for %.1fs; press the PHYSICAL button once." %
                  (common.REAL_BUTTON_VALUE, common.IGN_PHASE_SELECTOR, a.seconds))
            start = time.monotonic()
            last = (-1, -1, -1)
            samples = 0
            while time.monotonic() - start < a.seconds:
                button = p.readb(common.REAL_BUTTON_VALUE)
                phase = p.readb(common.IGN_PHASE_SELECTOR)
                ign = p.readb(common.IGN_CODE)
                sample = (button, phase, ign)
                samples += 1
                if sample != last:
                    print("  %+7.3fs  real_button=%d  phase=%d  ign=%d" %
                          (time.monotonic() - start, button, phase, ign))
                    last = sample
            print("samples=%d final_button=%d final_phase=%d final_ign=%d" %
                  (samples, last[0], last[1], last[2]))
        elif a.command == "hold":
            print("HOLD_ONLY ready:", fmt(ctl.hold()))
            print("Physically verify all three held outputs before 'off'.")
        elif a.command == "off":
            print("virtual button Off result:", fmt(ctl.pulse(True, a.trigger_only)))
        elif a.command == "release":
            print("holds released after:", fmt(ctl.release(a.force)))
    return 0


if __name__ == "__main__":
    try: sys.exit(main())
    except (ControlError, poke.PokeError) as exc:
        print("ERROR:", exc, file=sys.stderr); sys.exit(2)
