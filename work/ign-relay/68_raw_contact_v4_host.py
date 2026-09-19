#!/usr/bin/env python3
"""Control and monitor V4's bounded raw Start/Stop-contact injection.

Safe sequence:
  hold -> physically verify ignition/PCM/fuel outputs -> off
  use the PHYSICAL button to restore Run -> release
"""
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
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


common = load("raw_contact_v4_common_host",
              os.path.join(HERE, "raw_contact_v4_common.py"))
poke_mod = load("poke381_v4", os.path.join(ROOT, "work", "rs-trigger", "381_poke.py"))
from peeklib import Peeker  # noqa: E402


class ControlError(RuntimeError):
    pass


class Controller:
    def __init__(self, peeker, poker, sleep=time.sleep):
        self.p = peeker
        self.pk = poker
        self.sleep = sleep

    def _u16(self, addr):
        return int.from_bytes(self.p.read(addr)[:2], "big")

    def status(self):
        contacts = self.p.readb(common.DEBOUNCED_CONTACTS)
        return {"arm": self.p.read32(common.TEST_ARM),
                "mode": self.p.readb(common.TEST_MODE_REQ),
                "latch_seen": self.p.readb(common.LATCH_HOOK_SEEN),
                "contact_seen": self.p.readb(common.CONTACT_HOOK_SEEN),
                "expired": self.p.readb(common.PULSE_EXPIRED),
                "ticks": self._u16(common.PULSE_TICKS),
                "raw": self._u16(common.RAW_INPUT_WORD),
                "contacts": contacts,
                "b7": (contacts >> 7) & 1,
                "b6": (contacts >> 6) & 1,
                "hist_a": self.p.read32(common.CONTACT_HISTORY_A),
                "hist_b": self.p.read32(common.CONTACT_HISTORY_B),
                "qf": self.p.readb(common.KEY_QF),
                "phase": self.p.readb(common.IGN_PHASE_SELECTOR),
                "ign": self.p.readb(common.IGN_CODE),
                "latch_state": self.p.readb(common.LATCH_SERVICE_STATE),
                "ign_cache": self.p.readb(common.LATCH_IGN_CACHE),
                "fuel_cache": self.p.readb(common.LATCH_FUEL_CACHE)}

    @staticmethod
    def ready(status):
        return (status["arm"] == common.MAGIC and
                status["latch_seen"] == 1 and status["contact_seen"] == 1 and
                status["latch_state"] == 0 and status["ign_cache"] == 1 and
                status["fuel_cache"] == 1)

    def wait(self, predicate, description, timeout=4.0, interval=0.03):
        deadline = time.monotonic() + timeout
        while True:
            status = self.status()
            if predicate(status):
                return status
            if time.monotonic() >= deadline:
                raise ControlError("timeout waiting for %s; %s" %
                                   (description, format_status(status)))
            self.sleep(interval)

    def hold(self, timeout=4.0):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.pk.poke32(common.TEST_ARM, common.MAGIC)
        return self.wait(self.ready, "both hooks and output-hold readiness", timeout)

    def request_off(self):
        status = self.status()
        if not self.ready(status):
            raise ControlError("holds/hooks not ready: " + format_status(status))
        if status["ign"] < 6:
            raise ControlError("BCM ignition is already below Run: " + format_status(status))
        if (status["raw"] & common.CONTACT_MASK) or status["b7"] or status["b6"]:
            raise ControlError("physical Start/Stop contacts are not released: " +
                               format_status(status))
        # Explicit mode-zero cycle rearms the bounded one-shot before every use.
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.wait(lambda item: item["expired"] == 0 and item["ticks"] == 0,
                  "contact pulse rearm")
        self.pk.poke8(common.TEST_MODE_REQ, 1)
        return self.status()

    def off(self, timeout=5.0):
        self.request_off()
        transitioned = None
        try:
            transitioned = self.wait(lambda item: item["ign"] < 6,
                                     "native ignition transition", timeout)
            self.wait(lambda item: item["expired"] == 1,
                      "bounded raw-contact pulse expiry", 2.0)
        finally:
            # Always restore native raw inputs; output holds remain armed.
            self.pk.poke8(common.TEST_MODE_REQ, 0)
        released = self.wait(
            lambda item: item["expired"] == 0 and item["ticks"] == 0 and
            item["b7"] == 0 and item["b6"] == 0,
            "native contact release and pulse rearm", 2.0)
        return transitioned, released

    def release(self, force=False):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        status = self.status()
        if status["ign"] < 6 and not force:
            raise ControlError("refusing to release output holds while BCM ignition is Off; "
                               "restore Run with the PHYSICAL button first or use --force")
        self.pk.poke32(common.TEST_ARM, 0)
        return status


def format_status(status):
    return ("arm=0x{arm:08X} mode={mode} latch_seen={latch_seen} "
            "contact_seen={contact_seen} expired={expired} ticks={ticks} "
            "raw=0x{raw:04X} b7/b6={b7}/{b6} hist={hist_a:08X}/{hist_b:08X} "
            "qf={qf} phase={phase} ign={ign} latch_state={latch_state} "
            "cache={ign_cache},{fuel_cache}").format(**status)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["status", "hold", "off", "release"])
    parser.add_argument("--iface", default="can0")
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--trigger-only", action="store_true",
                        help="for off: request the pulse without waiting")
    parser.add_argument("--force", action="store_true",
                        help="for release: clear holds even while BCM ignition is Off")
    args = parser.parse_args()

    with Peeker(iface=args.iface) as peeker:
        peeker.assert_live()
        ctl = Controller(peeker, poke_mod.Poker(peeker))
        if args.command == "status":
            print(format_status(ctl.status()))
        elif args.command == "hold":
            print("HOLD_ONLY ready:", format_status(ctl.hold(args.timeout)))
            print("PHYSICALLY VERIFY ignition, PCM Power and fuel-pump outputs before 'off'.")
        elif args.command == "off":
            if args.trigger_only:
                print("raw-contact Off requested:", format_status(ctl.request_off()))
            else:
                transitioned, released = ctl.off(args.timeout)
                print("native ignition transition:", format_status(transitioned))
                print("contact pulse released; output holds remain:", format_status(released))
                print("Use the PHYSICAL button to restore Run before 'release'.")
        elif args.command == "release":
            print("output holds released after:", format_status(ctl.release(args.force)))
            print("current:", format_status(ctl.status()))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ControlError, poke_mod.PokeError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        sys.exit(2)
