#!/usr/bin/env python3
"""Host tests for V4 raw-contact ignition-Off control."""
import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("raw_contact_host", HERE / "68_raw_contact_v4_host.py")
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
        return int(self.values.get(addr, 0)).to_bytes(4, "big")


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


class RawContactHostTests(unittest.TestCase):
    def ready(self):
        c = host.common
        return {c.TEST_ARM: c.MAGIC, c.TEST_MODE_REQ: 0,
                c.LATCH_HOOK_SEEN: 1, c.CONTACT_HOOK_SEEN: 1,
                c.PULSE_EXPIRED: 0, c.PULSE_TICKS: 0,
                c.RAW_INPUT_WORD: 0, c.DEBOUNCED_CONTACTS: 0,
                c.CONTACT_HISTORY_A: 0, c.CONTACT_HISTORY_B: 0,
                c.KEY_QF: 3, c.IGN_PHASE_SELECTOR: 3, c.IGN_CODE: 6,
                c.LATCH_SERVICE_STATE: 0, c.LATCH_IGN_CACHE: 1,
                c.LATCH_FUEL_CACHE: 1}

    def test_off_rearms_before_requesting_contact_pulse(self):
        p = FakePeeker(self.ready())
        pk = FakePoker(p)
        ctl = host.Controller(p, pk, sleep=lambda _seconds: None)
        ctl.request_off()
        self.assertEqual(pk.writes, [(host.common.TEST_MODE_REQ, 0, 1),
                                     (host.common.TEST_MODE_REQ, 1, 1)])

    def test_off_refuses_when_physical_contacts_are_not_released(self):
        values = self.ready()
        values[host.common.DEBOUNCED_CONTACTS] = 0x80
        p = FakePeeker(values)
        ctl = host.Controller(p, FakePoker(p), sleep=lambda _seconds: None)
        with self.assertRaises(host.ControlError):
            ctl.request_off()

    def test_release_refuses_while_bcm_ignition_is_off(self):
        values = self.ready()
        values[host.common.IGN_CODE] = 2
        p = FakePeeker(values)
        pk = FakePoker(p)
        ctl = host.Controller(p, pk, sleep=lambda _seconds: None)
        with self.assertRaises(host.ControlError):
            ctl.release()
        self.assertNotIn((host.common.TEST_ARM, 0, 4), pk.writes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
