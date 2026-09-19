#!/usr/bin/env python3
"""Host-controller tests using deterministic fake peek/poke transports."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "hold_outputs_host", HERE / "44_hold_outputs_host.py")
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)


class FakePeeker:
    def __init__(self, values):
        self.values = dict(values)

    def read32(self, addr):
        return self.values.get(addr, 0)

    def readb(self, addr):
        return self.values.get(addr, 0) & 0xFF

    def read(self, addr):
        value = self.values.get(addr, 0)
        return int(value).to_bytes(4, "big")


class FakePoker:
    def __init__(self, peeker):
        self.p = peeker
        self.writes = []

    def poke8(self, addr, value):
        self.writes.append((addr, value, 1))
        self.p.values[addr] = value & 0xFF

    def poke32(self, addr, value):
        self.writes.append((addr, value, 4))
        self.p.values[addr] = value & 0xFFFFFFFF


class HoldControllerTests(unittest.TestCase):
    def ready(self):
        c = host.common
        return {
            c.TEST_ARM: 0,
            c.TEST_MODE_REQ: 0,
            c.LATCH_HOOK_SEEN: 1,
            c.OFF_EXPIRED: 0,
            c.OFF_TICKS: 0,
            c.IGN_CODE: 7,
            c.LATCH_SERVICE_STATE: 0,
            c.LATCH_IGN_CACHE: 1,
            c.LATCH_FUEL_CACHE: 1,
        }

    def test_arm_writes_mode_before_magic(self):
        p = FakePeeker(self.ready())
        pk = FakePoker(p)
        ctl = host.HoldController(p, pk, sleep=lambda _s: None)
        ctl.arm_hold(timeout=0.01, interval=0)
        self.assertEqual(pk.writes[:2], [
            (host.common.TEST_MODE_REQ, 0, 1),
            (host.common.TEST_ARM, host.common.MAGIC, 4),
        ])

    def test_off_refuses_without_latch_readiness(self):
        values = self.ready()
        values[host.common.LATCH_FUEL_CACHE] = 0
        p = FakePeeker(values)
        pk = FakePoker(p)
        ctl = host.HoldController(p, pk, sleep=lambda _s: None)
        with self.assertRaises(host.ControlError):
            ctl.request_off()
        self.assertEqual(pk.writes, [])

    def test_release_restores_mode_before_clearing_arm(self):
        values = self.ready()
        values[host.common.TEST_ARM] = host.common.MAGIC
        values[host.common.TEST_MODE_REQ] = 1
        p = FakePeeker(values)
        pk = FakePoker(p)
        ctl = host.HoldController(p, pk, sleep=lambda _s: None)
        ctl.release(timeout=0.01, interval=0)
        self.assertEqual(pk.writes, [
            (host.common.TEST_MODE_REQ, 0, 1),
            (host.common.TEST_ARM, 0, 4),
        ])


if __name__ == "__main__":
    unittest.main(verbosity=2)
