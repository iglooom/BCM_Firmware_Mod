#!/usr/bin/env python3
"""Trigger and monitor the ignition-OFF/output-hold test firmware.

Safe order:
  hold    -> output holds first, wait for native latch-service readiness
  off     -> bounded virtual ignition-Off interval, no button press
  recover -> stop forcing Off but retain all output holds
  release -> recover Run first, then release the physical-output holds
"""
import argparse
import importlib.util
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "work", "bench"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


common = load_module("hold_outputs_common",
                     os.path.join(HERE, "hold_outputs_common.py"))
poke_mod = load_module("poke381", os.path.join(ROOT, "work", "rs-trigger",
                                                "381_poke.py"))
from peeklib import Peeker  # noqa: E402

Poker = poke_mod.Poker


class ControlError(RuntimeError):
    pass


class HoldController:
    def __init__(self, peeker, poker, sleep=time.sleep):
        self.p = peeker
        self.pk = poker
        self.sleep = sleep

    def _read_u16(self, addr):
        return int.from_bytes(self.p.read(addr)[:2], "big")

    def status(self):
        return {
            "arm": self.p.read32(common.TEST_ARM),
            "mode_req": self.p.readb(common.TEST_MODE_REQ),
            "hook_seen": self.p.readb(common.LATCH_HOOK_SEEN),
            "off_expired": self.p.readb(common.OFF_EXPIRED),
            "off_ticks": self._read_u16(common.OFF_TICKS),
            "ign_code": self.p.readb(common.IGN_CODE),
            "latch_state": self.p.readb(common.LATCH_SERVICE_STATE),
            "ign_cache": self.p.readb(common.LATCH_IGN_CACHE),
            "fuel_cache": self.p.readb(common.LATCH_FUEL_CACHE),
        }

    @staticmethod
    def is_ready(s):
        return (s["arm"] == common.MAGIC and s["hook_seen"] == 1 and
                s["latch_state"] == 0 and s["ign_cache"] == 1 and
                s["fuel_cache"] == 1)

    def wait_for(self, predicate, description, timeout=3.0, interval=0.05):
        deadline = time.monotonic() + timeout
        last = None
        while True:
            last = self.status()
            if predicate(last):
                return last
            if time.monotonic() >= deadline:
                raise ControlError("timeout waiting for %s; last=%s" %
                                   (description, format_status(last)))
            self.sleep(interval)

    def arm_hold(self, timeout=3.0, interval=0.05):
        # Make-before-break: host request first, arm magic last.
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        self.pk.poke32(common.TEST_ARM, common.MAGIC)
        return self.wait_for(self.is_ready, "latch hook/cache readiness",
                             timeout, interval)

    def request_off(self):
        s = self.status()
        if not self.is_ready(s):
            raise ControlError("refusing Off: output hold not ready; %s" %
                               format_status(s))
        if s["ign_code"] < 6:
            raise ControlError("refusing Off: OEM ignition is not Run (ign=%d)" %
                               s["ign_code"])
        self.pk.poke8(common.TEST_MODE_REQ, 1)

    def monitor_off_cycle(self, timeout=8.0, interval=0.05):
        entered = self.wait_for(lambda s: s["ign_code"] == 1,
                                "forced ign_code=1", 2.0, interval)
        print("forced-Off entered:", format_status(entered))
        expired = self.wait_for(lambda s: s["off_expired"] == 1,
                                "bounded-Off expiry", timeout, interval)
        print("bounded-Off expired:", format_status(expired))
        # Explicit mode-zero request clears expiry and prevents immediate re-entry.
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        recovered = self.wait_for(
            lambda s: s["ign_code"] >= 6 and s["off_expired"] == 0 and
            s["off_ticks"] == 0,
            "OEM Run recovery with holds retained", 3.0, interval)
        return recovered

    def recover(self, timeout=3.0, interval=0.05):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        return self.wait_for(
            lambda s: s["ign_code"] >= 6 and s["off_expired"] == 0,
            "OEM Run recovery", timeout, interval)

    def release(self, timeout=3.0, interval=0.05, force=False):
        self.pk.poke8(common.TEST_MODE_REQ, 0)
        try:
            recovered = self.wait_for(
                lambda s: s["ign_code"] >= 6 and s["off_expired"] == 0,
                "OEM Run before output release", timeout, interval)
        except ControlError:
            if not force:
                raise
            recovered = self.status()
        self.pk.poke32(common.TEST_ARM, 0)
        return recovered


def format_status(s):
    return ("arm=0x{arm:08X} mode={mode_req} seen={hook_seen} "
            "expired={off_expired} ticks={off_ticks} ign={ign_code} "
            "latch_state={latch_state} cache(ign,fuel)={ign_cache},{fuel_cache}"
            .format(**s))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["status", "hold", "off", "recover",
                                        "release"])
    ap.add_argument("--iface", default="can0")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--trigger-only", action="store_true",
                    help="for 'off': do not wait for expiry/recovery")
    ap.add_argument("--force", action="store_true",
                    help="for 'release': clear output hold even if Run did not recover")
    args = ap.parse_args()

    with Peeker(iface=args.iface) as p:
        p.assert_live()
        ctl = HoldController(p, Poker(p))
        if args.command == "status":
            print(format_status(ctl.status()))
        elif args.command == "hold":
            print("HOLD_ONLY ready:", format_status(
                ctl.arm_hold(timeout=args.timeout)))
            print("PHYSICALLY VERIFY ignition, PCM Power and fuel-pump outputs before 'off'.")
        elif args.command == "off":
            ctl.request_off()
            print("bounded Off requested")
            if not args.trigger_only:
                print("recovered HOLD_ONLY:", format_status(
                    ctl.monitor_off_cycle(timeout=args.timeout)))
        elif args.command == "recover":
            print("recovered HOLD_ONLY:", format_status(
                ctl.recover(timeout=args.timeout)))
        elif args.command == "release":
            prior = ctl.release(timeout=args.timeout, force=args.force)
            print("output holds released after:", format_status(prior))
            print("current:", format_status(ctl.status()))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ControlError, poke_mod.PokeError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        sys.exit(2)
