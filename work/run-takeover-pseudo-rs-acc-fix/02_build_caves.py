#!/usr/bin/env python3
"""Build combined ACC-FIX and LOCK-triggered pseudo-RS retained-run caves.

The pseudo-RS implementation is unchanged from the clean final build. Both
FlexCAN TX packer hooks additionally run the proven ACC-FIX 0x030 remap before
the pseudo-RS/0x150 handling, using a separate edge latch at 0x40011000.
"""
import importlib.util
import json
import os
import sys
import traceback

ROOT = "/home/gl/Projects/ford/BCM/Research"
HERE = os.path.join(ROOT, "work", "run-takeover-pseudo-rs-acc-fix")
BASE_BUILDER = os.path.join(ROOT, "work", "rke-lock-rs", "build_integrated_v2.py")

spec = importlib.util.spec_from_file_location("integrated_base", BASE_BUILDER)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load integrated base builder")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

CAVE2 = 0x117400
PWPCK_CAVE = 0x11A000
SHUTDOWN_CAVE1 = 0x11A400
RS_DOUBLECLICK_CAVE = 0x11B000
SCL_VIEW_CAVES = (0x117B00, 0x117B80, 0x117C00)
LATCH_CAVE = 0x11D000
PCM_CAVE = 0x11D100
CTRL_CAVE = 0x11D200
RFA_RX_CAVE = 0x11D400
PD13_CAVE = 0x11D900

H1 = 0xFC2C2; RET1 = 0xFC2C6; OEM_H1 = bytes.fromhex("5CEA0000")
H2 = 0xFC440; RET2 = 0xFC444; OEM_H2 = bytes.fromhex("00E7B07D")
PWPCK_HOOK = 0x49842; PWPCK_RET = 0x49846; OEM_PWPCK = bytes.fromhex("347F023A")
LATCH_HOOK = 0x452A8; LATCH_RET = 0x452AC; OEM_LATCH = bytes.fromhex("30E73D0F")
PCM_HOOK = 0x42F54; PCM_RET = 0x3B4D2; OEM_PCM = bytes.fromhex("79FF857E")
CTRL_HOOK = 0x40518; CTRL_RET = 0x4051C; OEM_CTRL = bytes.fromhex("70C8E000")
RFA_RX_HOOK = 0x48C6E; RFA_RX_RET = 0x48C72; OEM_RFA_RX = bytes.fromhex("182106D0")
PD13_HOOK = 0x50736; PD13_RET = 0x5073A; OEM_PD13 = bytes.fromhex("7348E000")
RS_DOUBLECLICK_HOOK = 0xADF5E; RS_DOUBLECLICK_RET = 0xADF62
OEM_RS_DOUBLECLICK = bytes.fromhex("A1042EF0")
SCL_VIEW_HOOKS = (0xB3262, 0xB34AA, 0xB363C)
SCL_VIEW_RETS = (0xB3266, 0xB34AE, 0xB3640)
OEM_SCL_VIEW = bytes.fromhex("30843CB1")
RS_STATE_TARGET = 0xADF92; OEM_RS_STATE = bytes.fromhex("4870")

MAGIC = 0x484F4C44  # "HOLD"
SCR = 0x40011200
HOLD = SCR + 4
PRESS_LATCH = SCR + 5
LOCKED_SEEN = SCR + 6
GATE_TICKS = SCR + 8
LATCH_TICKS = SCR + 10
PCM_TICKS = SCR + 12
LATCH_SEEN = SCR + 14
PCM_SEEN = SCR + 15
CONFIRM = SCR + 16
CONTACT_TICKS = SCR + 18
RFA_COUNT = SCR + 20
PREHOLD = 1
CONTACT = 2
DOOR_OPEN = 4
DOOR_CLOSE = 5
RFA_LOCK = 6
RFA_RELEASE = 7
RFA_RELEASE_WAIT = 8
PSEUDO_DARK = 9
PSEUDO_HOLD = 10
PSEUDO_DARK_CYCLES = 5
PREHOLD_CONFIRM = 20
CONTACT_DURATION = 60
DOOR_OPEN_FRAMES = 4
DOOR_CLOSE_FRAMES = 5
RFA_LOCK_FRAMES = 1
RFA_EVENT_TIMEOUT = 200
CONTACT_MASK = 0x6000
RKE_IMG = 0x40000918
DDM_LATCH = 0x40000931
IGN = 0x40002E3F
PWPCK = 0x40002F5A
IMMO_TARGET_STATUS = 0x40002E1C
PATS_MODE = 0x400019E5
PATS_FLAGS = 0x40001D88
CONTACTS = 0x40003D73
RFA_ARRIVED = 0x400004FE
RFA_RKE_GROUP_EVENT = 0x40007AFA
RFA_MS100_GROUP_EVENT = 0x40007B04
RFA_KV_EVENT = 0x40007B17
RFA_PKEY_EVENT = 0x40007B19
RKE_CODE = 0x40002DA2
RKE_ANNOUNCE = 0x40003F53
PKEY_ANNOUNCE = 0x40003F54
RS_VERDICT = 0x40002F7A
RS_VERDICT_DIRTY = 0x40003FFB
RS_VERDICT_DIRTY2 = 0x40003FFC
RS_SESSION_LATCH = 0x40003CB0
RS_SEQ_STATE_WORD = 0x40009674
RS_STORED_FOB_ID = 0x4000966B
RS_CANCEL = 0x40003CB2
RS_COUNT = SCR + 22
TRIGGER_FOB_ID = SCR + 24
PWPCK_COUNT = SCR + 25
DIAG_CODE = SCR + 26
RS_EXIT_INHIBIT = SCR + 26
SCL_DIAG_MUX = SCR + 27
SCL_DIAG_SLOTS = (
    0x40003CB1,  # native-RS ignition request; bit7
    0x40002E3F,  # internal ignition
    0x4000980A,  # supervisor mode in high nibble
    0x4000980D,  # secondary enum-4 enable is word bit17 / byte bit1
    0x400097C8, 0x400097C9,  # secondary threshold A, big-endian
    0x40002D32, 0x40002D33,  # secondary threshold B, big-endian
    0x40002EB4,  # SCLFailureInd
    0x400097FB,  # working target
    0x400097FF,  # latched target
    0x40009804,  # actual decoded state
    0x40003C12,  # normal locked-target request; bit0
    0x40003C14,  # auth request bit0; unlock-target request bit5
    0x40003BFF,  # primary communication-health source; bit0
    0x40002F91,  # PCM start request
)
SCL_DIAG_CS = 0xFFFC4220  # MS 0x295
DOOR_CS = 0xFFFC4090
PSEUDO_FRAMES = [
    # Exact climate-working capture. 0x295 and 0x2A0 remain OEM/live.
    (0xFFFC40D0,
     [(1, 0x03), (2, 0x01), (3, 0x3E), (4, 0xD9), (5, 0x01), (7, 0x02)],
     [(1, 0x83), (2, 0x00), (3, 0x3F), (4, 0xD9), (5, 0x00), (7, 0x02)]),
    (0xFFFC42C0, [(0, 0x11)], [(0, 0x11)]),
]
PSEUDO_MASKED_FRAMES = [
    # Preserve packed neighbours: only PwPck high nibble and rheostat bits.
    (0xFFFC4300, [(6, 0xF0, 0x80)], [(6, 0xF0, 0x80)]),
    (0xFFFC4150, [(2, 0x3C, 0x00)], [(2, 0x3C, 0x00)]),
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def LDR(reg, address):
    high = ((address + 0x8000) >> 16) & 0xFFFF
    low = address & 0xFFFF
    low_text = "-0x%04X" % (0x10000 - low) if low & 0x8000 else "0x%04X" % low
    return ["e_lis %s,0x%04X" % (reg, high),
            "e_add16i %s,%s,%s" % (reg, reg, low_text)]


def accfix_core(mbreg):
    """Return the proven ACC-FIX body without its outer save-frame prologue."""
    body = base.accfix_body(mbreg)
    expected_prologue = ["e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)",
                         "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)"]
    require(body[:4] == expected_prologue,
            "integrated base ACC-FIX prologue changed unexpectedly")
    return body[4:]


def magic_check(base_reg):
    return ["e_lwz r0,0x0(%s)" % base_reg,
            "e_lis r4,0x%04X" % (MAGIC >> 16),
            "e_or2i r4,0x%04X" % (MAGIC & 0xFFFF),
            "cmplw r0,r4"]


def stored_fob_matches_trigger():
    """Compare OEM stored RS fob ID with the physical trigger's captured ID."""
    return (LDR("r4", RS_STORED_FOB_ID) + ["e_lbz r0,0x0(r4)"] +
            LDR("r3", TRIGGER_FOB_ID) + ["e_lbz r3,0x0(r3)", "cmplw r0,r3"])


def rs_cancel_writes():
    """Publish the proven verdict-zero cancel and native RSCANCEL bit."""
    p = LDR("r4", RS_VERDICT) + ["se_li r0,0x0", "e_stb r0,0x0(r4)"]
    p += LDR("r4", RS_VERDICT_DIRTY) + ["e_li r0,0xFF", "e_stb r0,0x0(r4)"]
    p += LDR("r4", RS_CANCEL) + ["e_lbz r0,0x0(r4)",
                                  "e_or2i r0,0x40", "e_stb r0,0x0(r4)"]
    return p


def clear_hold():
    return LDR("r3", SCR) + ["se_li r0,0x0", "e_stb r0,0x4(r3)",
                              "e_stb r0,0x6(r3)", "e_stb r0,0x7(r3)",
                              "e_stw r0,0x8(r3)", "e_stw r0,0xC(r3)",
                              "e_stw r0,0x10(r3)", "e_stw r0,0x14(r3)",
                              "e_stw r0,0x0(r3)"]


def shutdown_suppress_core(mbreg, done_label, not_150_label=None):
    """Rewrite only HS 0x150 ImmoControlCmd SHUTDOWN(6) to IDLE(0)."""
    p = ["e_lis r0,0xFFFC", "e_or2i r0,0x00A0", "cmplw %s,r0" % mbreg]
    if not_150_label is not None:
        p += [("BNE", not_150_label)]
    else:
        p += [("BNE", done_label)]
    p += LDR("r3", SCR) + magic_check("r3") + [
        ("BNE", done_label),
        "e_lbz r0,0x7(r3)", "e_cmpli cr0,r0,0x%X" % CONTACT,
        ("BLT", done_label),
        "e_lbz r4,0xA(%s)" % mbreg,
        "e_andi. r0,r4,0x07", "se_cmpi r0,0x6", ("BNE", done_label),
        "e_and2i. r4,0xF8", "e_stb r4,0xA(%s)" % mbreg,
        ("B", done_label)]
    return p


def authorization_bypass_body():
    """Skip the OEM latch prerequisite checks only during handover ownership."""
    p = ["e_stwu r1,-0x20(r1)", "e_stw r0,0x8(r1)",
         "e_stw r3,0xC(r1)", "e_stw r4,0x10(r1)"]
    p += LDR("r4", SCR) + [
         "e_lwz r0,0x0(r4)",
         "e_lis r3,0x%04X" % (MAGIC >> 16),
         "e_or2i r3,0x%04X" % (MAGIC & 0xFFFF), "cmplw r0,r3",
         ("BNE", "AUTH_OEM"), "e_lbz r0,0x7(r4)",
         "e_cmpli cr0,r0,0x%X" % PWPCK_2, ("BLT", "AUTH_OEM"),
         "e_cmpli cr0,r0,0x%X" % HOLDING, ("BGE", "AUTH_OEM"),
         "e_lwz r0,0x8(r1)", "e_lwz r3,0xC(r1)",
         "e_lwz r4,0x10(r1)", "e_add16i r1,r1,0x20",
         # Replay the setup skipped with the predicates. r6 must address
         # 0x40002E14 because the OEM success block copies bytes +2..+6.
         "e_lis r5,0x4000", "e_add16i r5,r5,0x2D20",
         "e_addi r6,r5,0xF4", "e_b 0x%X" % AUTH_BYPASS_SUCCESS,
         ("LBL", "AUTH_OEM"),
         "e_lwz r0,0x8(r1)", "e_lwz r3,0xC(r1)",
         "e_lwz r4,0x10(r1)", "e_add16i r1,r1,0x20",
         # Displaced instruction at 0xA9334.
         "e_lis r5,0x4000", ("BRRET",)]
    return p


def shutdown_cave1_body():
    p = ["e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)",
         "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)"]
    p += accfix_core("r10")
    p += shutdown_suppress_core("r10", "SHUT1_DONE")
    p += [("LBL", "SHUT1_DONE")]
    p += base.tail(["e_sth r7,0x0(r10)"])
    return p


def gate_body(mbreg):
    """Suppress shutdown, arm on LOCK, release on RemoteStart/unlatch."""
    p = shutdown_suppress_core(mbreg, "GATE_DONE", "GATE_NORMAL")
    p += [("LBL", "GATE_NORMAL"),
         "e_lis r0,0xFFFC", "e_or2i r0,0x4090", "cmplw %s,r0" % mbreg,
         ("BEQ", "GATE_03A"),
         "e_lis r0,0xFFFC", "e_or2i r0,0x40D0", "cmplw %s,r0" % mbreg,
         ("BNE", "GATE_DONE")]

    # PD13 drives the real input. Use complete OEM 0x080 periods only as a
    # bounded clock; r4 showed that the assumed d4 bit5 polarity/mapping stayed
    # at 0xD5 and deadlocked the prior confirmation gate. Never read or modify
    # any 0x080 payload byte here.
    p += LDR("r3", SCR) + magic_check("r3") + [("BNE", "GATE_DONE"),
          "e_lbz r0,0x7(r3)", "se_cmpi r0,0x%X" % DOOR_OPEN,
          ("BNE", "DOOR_CHECK_CLOSE"),
          "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
          "e_cmpli cr0,r0,0x%X" % DOOR_OPEN_FRAMES, ("BLT", "GATE_DONE"),
          "se_li r0,0x0", "e_stb r0,0x14(r3)",
          "e_li r0,0x%X" % DOOR_CLOSE, "e_stb r0,0x7(r3)",
          ("B", "GATE_DONE"),
          ("LBL", "DOOR_CHECK_CLOSE"), "se_cmpi r0,0x%X" % DOOR_CLOSE,
          ("BNE", "DOOR_CHECK_LOCK"),
          "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
          "e_cmpli cr0,r0,0x%X" % DOOR_CLOSE_FRAMES, ("BLT", "GATE_DONE"),
          "se_li r0,0x0", "e_stb r0,0x14(r3)",
          "e_li r0,0x%X" % RFA_LOCK, "e_stb r0,0x7(r3)",
          ("B", "GATE_DONE"),
          ("LBL", "DOOR_CHECK_LOCK"), "se_cmpi r0,0x%X" % RFA_LOCK,
          ("BNE", "DOOR_CHECK_RELEASE"),
          "e_lbz r0,0x14(r3)", "se_cmpi r0,0x0",
          ("BNE", "RFA_WAIT_RX"),
          # One full OEM 0x080 after confirmed close before RX injection.
          "se_li r0,0x1", "e_stb r0,0x14(r3)", ("B", "GATE_DONE"),
          ("LBL", "RFA_WAIT_RX"), ("B", "GATE_DONE"),
          ("LBL", "DOOR_CHECK_RELEASE"), ("B", "GATE_DONE"),
          ("LBL", "GATE_03A")]

    # Active release paths are evaluated before any new LOCK edge. A complete
    # RemoteStart enum 8 is an immediate escape; UNLOCK enum 2 deliberately is
    # not, so the user can unlock the doors while the retained run continues.
    p += LDR("r3", SCR) + magic_check("r3") + [("BNE", "GATE_INACTIVE")]
    # 0x3A remains entirely OEM. Locking must be generated by BCM after it
    # consumes the synthetic RFA RX frames above.
    # Primary bounded escape: 0x3A is observed at about 60 ms, so 500
    # invocations allow roughly 30 s for this short diagnostic.
    p += ["e_lhz r0,0x8(r3)", "e_addi r0,r0,0x1", "e_sth r0,0x8(r3)",
          "e_cmpl16i. r0,0x%X" % GATE_TIMEOUT, ("BGE", "GATE_CANCEL")]
    # Synthetic enum-8 states must not abort themselves. Re-enable the physical
    # RemoteStart abort only after native session confirmation reaches HOLDING.
    p += ["e_lbz r0,0x7(r3)", "se_cmpi r0,0x%X" % HOLDING,
          ("BNE", "GATE_SKIP_RS_ABORT")]
    p += LDR("r4", RKE_CODE) + ["e_lhz r0,0x0(r4)",
                                        "e_andi. r0,r0,0x0F", "se_cmpi r0,0x8",
                                        ("BEQ", "GATE_CANCEL"),
                                        ("LBL", "GATE_SKIP_RS_ABORT")]
    # Vehicle-proven DDM image: 0x30 d7 bit3 set=latched/locked. Arm the
    # physical escape only after observing locked, then clear on locked->0.
    p += LDR("r4", DDM_LATCH) + ["e_lbz r0,0x0(r4)",
                                      "e_andi. r0,r0,0x08", ("BEQ", "GATE_UNLATCHED"),
                                      "se_li r0,0x1", "e_stb r0,0x6(r3)",
                                      ("B", "GATE_OUTPUT")]
    p += [("LBL", "GATE_UNLATCHED"), "e_lbz r0,0x6(r3)",
          "se_cmpi r0,0x1", ("BNE", "GATE_BUTTON"), ("B", "GATE_CANCEL"),
          ("LBL", "GATE_OUTPUT"), ("B", "GATE_BUTTON"),
          ("LBL", "GATE_INACTIVE")]

    # Clear a stale LOCK edge latch on release while inactive.
    p += [("LBL", "GATE_BUTTON")]
    p += LDR("r3", RKE_IMG) + ["e_lbz r0,0x7(r3)",
                                    "e_andi. r0,r0,0x01", ("BEQ", "GATE_RELEASE")]
    p += LDR("r4", PRESS_LATCH) + ["e_lbz r0,0x0(r4)",
                                        "se_cmpi r0,0x0", ("BNE", "GATE_DONE"),
                                        "se_li r0,0x1", "e_stb r0,0x0(r4)"]
    # Do not re-arm an already active controller.
    p += LDR("r4", SCR) + magic_check("r4") + [("BEQ", "GATE_DONE")]

    # Same strict trigger predicates established by runtors2.
    p += LDR("r3", RKE_IMG) + ["e_lbz r0,0x1(r3)",
                                    "e_andi. r0,r0,0x80", ("BEQ", "GATE_DONE")]
    p += ["e_lbz r0,0xC(%s)" % mbreg, "e_andi. r0,r0,0x80",
          ("BEQ", "GATE_DONE")]
    p += LDR("r4", IGN) + ["e_lbz r0,0x0(r4)",
                                "e_cmpli cr0,r0,0x6", ("BLT", "GATE_DONE")]
    p += LDR("r4", PWPCK) + ["e_lbz r0,0x0(r4)",
                                  "se_cmpi r0,0x5", ("BNE", "GATE_DONE")]

    # Publish hold state first and magic last.
    p += LDR("r3", SCR) + ["se_li r0,0x0", "e_stw r0,0x0(r3)",
                                "e_stw r0,0x4(r3)", "e_stw r0,0x8(r3)",
                                "e_stw r0,0xC(r3)", "e_stw r0,0x10(r3)",
                                "e_stw r0,0x14(r3)"]
    # Preserve the authenticated physical trigger's PKeyId. It is not a fixed
    # value: vehicle captures have shown IDs 2 and 8 on different triggers.
    p += LDR("r4", RKE_IMG) + ["e_lbz r0,0x4(r4)", "e_stb r0,0x18(r3)",
                                "se_li r0,0x0", "e_stb r0,0x19(r3)",
                                "e_stb r0,0x1A(r3)", "e_stb r0,0x1B(r3)",
                                "se_li r0,0x1",
                                "e_stb r0,0x4(r3)", "e_stb r0,0x5(r3)",
                                "e_stb r0,0x7(r3)",
                                "e_lis r0,0x%04X" % (MAGIC >> 16),
                                "e_or2i r0,0x%04X" % (MAGIC & 0xFFFF),
                                "e_stw r0,0x0(r3)", ("B", "GATE_DONE")]

    p += [("LBL", "GATE_CANCEL")]
    p += rs_cancel_writes()
    p += [("LBL", "GATE_CLEAR")]
    p += clear_hold() + [("B", "GATE_DONE"), ("LBL", "GATE_RELEASE")]
    p += LDR("r4", PRESS_LATCH) + ["se_li r0,0x0", "e_stb r0,0x0(r4)",
                                        ("LBL", "GATE_DONE")]
    return p


def pseudo_gate_body(mbreg):
    """Arm on LOCK; in pseudo mode exit only on RS or BCM ignition-On."""
    p = shutdown_suppress_core(mbreg, "PG_DONE", "PG_NORMAL")
    p += [("LBL", "PG_NORMAL"),
          "e_lis r0,0xFFFC", "e_or2i r0,0x4090", "cmplw %s,r0" % mbreg,
          ("BEQ", "PG_03A"),
          "e_lis r0,0xFFFC", "e_or2i r0,0x40D0", "cmplw %s,r0" % mbreg,
          ("BNE", "PG_DONE")]

    # 0x080 is only the established bounded clock for PD13 sequencing.
    p += LDR("r3", SCR) + magic_check("r3") + [("BNE", "PG_DONE"),
          "e_lbz r0,0x7(r3)", "se_cmpi r0,0x%X" % DOOR_OPEN,
          ("BNE", "PG_DOOR_CLOSE"),
          "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
          "e_cmpli cr0,r0,0x%X" % DOOR_OPEN_FRAMES, ("BLT", "PG_DONE"),
          "se_li r0,0x0", "e_stb r0,0x14(r3)",
          "e_li r0,0x%X" % DOOR_CLOSE, "e_stb r0,0x7(r3)", ("B", "PG_DONE"),
          ("LBL", "PG_DOOR_CLOSE"), "se_cmpi r0,0x%X" % DOOR_CLOSE,
          ("BNE", "PG_DOOR_LOCK"),
          "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
          "e_cmpli cr0,r0,0x%X" % DOOR_CLOSE_FRAMES, ("BLT", "PG_DONE"),
          "se_li r0,0x0", "e_stb r0,0x14(r3)",
          "e_li r0,0x%X" % RFA_LOCK, "e_stb r0,0x7(r3)", ("B", "PG_DONE"),
          ("LBL", "PG_DOOR_LOCK"), "se_cmpi r0,0x%X" % RFA_LOCK,
          ("BNE", "PG_DONE"), "e_lbz r0,0x14(r3)", "se_cmpi r0,0x0",
          ("BNE", "PG_DONE"), "se_li r0,0x1", "e_stb r0,0x14(r3)",
          ("B", "PG_DONE"), ("LBL", "PG_03A")]

    p += LDR("r3", SCR) + magic_check("r3") + [("BNE", "PG_INACTIVE"),
          "e_lbz r0,0x7(r3)", "e_cmpli cr0,r0,0x%X" % PSEUDO_DARK,
          ("BLT", "PG_DONE")]
    # Physical RS is decoded to committed enum 8. Door unlock/open is ignored.
    p += LDR("r4", RKE_CODE) + ["e_lhz r0,0x0(r4)",
          "e_andi. r0,r0,0x0F", "se_cmpi r0,0x8", ("BEQ", "PG_CLEAR_RS")]
    # Internal ignition is not one of the MS-CAN bytes rewritten below.
    p += LDR("r4", IGN) + ["e_lbz r0,0x0(r4)",
          "e_cmpli cr0,r0,0x6", ("BGE", "PG_CLEAR"), ("B", "PG_DONE"),
          ("LBL", "PG_INACTIVE")]

    # Keep lockless-RS remapping inhibited until the pseudo-exit RS command has
    # genuinely released. Clearing on committed enum zero avoids scheduler-order
    # races between this TX hook and APP_rs_seq_machine.
    p += LDR("r4", RKE_CODE) + ["e_lhz r0,0x0(r4)",
          "e_cmpl16i. r0,0x0", ("BNE", "PG_BUTTON")]
    p += LDR("r4", RS_EXIT_INHIBIT) + ["se_li r0,0x0", "e_stb r0,0x0(r4)",
          ("LBL", "PG_BUTTON")]
    p += LDR("r3", RKE_IMG) + ["e_lbz r0,0x7(r3)",
          "e_andi. r0,r0,0x01", ("BEQ", "PG_RELEASE")]
    p += LDR("r4", PRESS_LATCH) + ["e_lbz r0,0x0(r4)",
          "se_cmpi r0,0x0", ("BNE", "PG_DONE"),
          "se_li r0,0x1", "e_stb r0,0x0(r4)"]
    p += LDR("r4", SCR) + magic_check("r4") + [("BEQ", "PG_DONE")]
    p += LDR("r3", RKE_IMG) + ["e_lbz r0,0x1(r3)",
          "e_andi. r0,r0,0x80", ("BEQ", "PG_DONE")]
    p += ["e_lbz r0,0xC(%s)" % mbreg, "e_andi. r0,r0,0x80",
          ("BEQ", "PG_DONE")]
    p += LDR("r4", IGN) + ["e_lbz r0,0x0(r4)",
          "e_cmpli cr0,r0,0x6", ("BLT", "PG_DONE")]
    p += LDR("r4", PWPCK) + ["e_lbz r0,0x0(r4)",
          "se_cmpi r0,0x5", ("BNE", "PG_DONE")]
    p += LDR("r3", SCR) + ["se_li r0,0x0", "e_stw r0,0x0(r3)",
          "e_stw r0,0x4(r3)", "e_stw r0,0x8(r3)",
          "e_stw r0,0xC(r3)", "e_stw r0,0x10(r3)", "e_stw r0,0x14(r3)",
          "e_stb r0,0x1A(r3)"]
    p += LDR("r4", RKE_IMG) + ["e_lbz r0,0x4(r4)", "e_stb r0,0x18(r3)",
          "se_li r0,0x1", "e_stb r0,0x4(r3)", "e_stb r0,0x5(r3)",
          "e_stb r0,0x7(r3)", "e_lis r0,0x%04X" % (MAGIC >> 16),
          "e_or2i r0,0x%04X" % (MAGIC & 0xFFFF), "e_stw r0,0x0(r3)",
          ("B", "PG_DONE"), ("LBL", "PG_CLEAR_RS")]
    p += LDR("r4", RS_EXIT_INHIBIT) + ["se_li r0,0x1", "e_stb r0,0x0(r4)",
          ("LBL", "PG_CLEAR")]
    p += clear_hold() + [("B", "PG_DONE"), ("LBL", "PG_RELEASE")]
    p += LDR("r4", PRESS_LATCH) + ["se_li r0,0x0", "e_stb r0,0x0(r4)",
          ("LBL", "PG_DONE")]
    return p


def scl_supervisory_diag_body(mbreg):
    """Serialize SCL supervisory/authentication boundaries in 0x295 d4:d5."""
    p = ["e_lis r3,0x%04X" % ((SCL_DIAG_CS >> 16) & 0xFFFF),
         "e_or2i r3,0x%04X" % (SCL_DIAG_CS & 0xFFFF),
         "cmplw %s,r3" % mbreg, ("BNE", "SCLD_DONE")]
    p += LDR("r3", SCR) + [
         "e_lbz r4,0x1B(r3)", "e_cmpli cr0,r4,0x10",
         ("BLT", "SCLD_SLOT_OK"), "se_li r4,0x0",
         ("LBL", "SCLD_SLOT_OK"), "e_add16i r0,r4,0x1",
         "e_stb r0,0x1B(r3)", "e_add16i r0,r4,0xC0",
         "e_stb r0,0xC(%s)" % mbreg]
    for slot in range(16):
        p += ["e_cmpli cr0,r4,0x%X" % slot,
              ("BEQ", "SCLD_SLOT_%d" % slot)]
    p += ["e_li r0,0xFF", ("B", "SCLD_STORE")]
    for slot, address in enumerate(SCL_DIAG_SLOTS):
        p += [("LBL", "SCLD_SLOT_%d" % slot)]
        p += LDR("r3", address) + ["e_lbz r0,0x0(r3)",
              ("B", "SCLD_STORE")]
    p += [("LBL", "SCLD_STORE"), "e_stb r0,0xD(%s)" % mbreg,
          ("LBL", "SCLD_DONE")]
    return p


def pseudo_ms_body(mbreg):
    """Apply the proven pseudo-RS MS-CAN presentation."""
    p = LDR("r3", SCR) + magic_check("r3") + [("BNE", "PS_DONE"),
         "e_lbz r0,0x7(r3)", "e_cmpli cr0,r0,0x%X" % PSEUDO_DARK,
         ("BLT", "PS_DONE")]
    # Tick only on 0x080, matching the proven standalone sequencer exactly.
    p += ["e_lis r4,0xFFFC", "e_or2i r4,0x40D0", "cmplw %s,r4" % mbreg,
          ("BNE", "PS_PHASE"), "se_cmpi r0,0x%X" % PSEUDO_DARK,
          ("BNE", "PS_PHASE"), "e_lbz r0,0x14(r3)",
          "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
          "e_cmpli cr0,r0,0x%X" % PSEUDO_DARK_CYCLES, ("BLT", "PS_PHASE"),
          "e_li r0,0x%X" % PSEUDO_HOLD, "e_stb r0,0x7(r3)",
          ("LBL", "PS_PHASE"), "e_lbz r0,0x7(r3)",
          "se_cmpi r0,0x%X" % PSEUDO_HOLD, "se_li r4,0x0",
          ("BLT", "PS_PHASE_READY"), "se_li r4,0x1",
          ("LBL", "PS_PHASE_READY")]
    for idx, (cs, dark, rs) in enumerate(PSEUDO_FRAMES):
        nf = "PS_NF%d" % idx
        rs_label = "PS_RS%d" % idx
        p += ["e_lis r3,0x%04X" % ((cs >> 16) & 0xFFFF),
              "e_or2i r3,0x%04X" % (cs & 0xFFFF), "cmplw %s,r3" % mbreg,
              ("BNE", nf), "se_cmpi r4,0x0", ("BNE", rs_label)]
        for offset, value in dark:
            p += ["e_li r0,0x%X" % value,
                  "e_stb r0,0x%X(%s)" % (0x8 + offset, mbreg)]
        p += [("B", "PS_DONE"), ("LBL", rs_label)]
        for offset, value in rs:
            p += ["e_li r0,0x%X" % value,
                  "e_stb r0,0x%X(%s)" % (0x8 + offset, mbreg)]
        p += [("B", "PS_DONE"), ("LBL", nf)]
    for idx, (cs, dark, rs) in enumerate(PSEUDO_MASKED_FRAMES):
        nf = "PS_MNF%d" % idx
        rs_label = "PS_MRS%d" % idx
        p += ["e_lis r3,0x%04X" % ((cs >> 16) & 0xFFFF),
              "e_or2i r3,0x%04X" % (cs & 0xFFFF), "cmplw %s,r3" % mbreg,
              ("BNE", nf), "se_cmpi r4,0x0", ("BNE", rs_label)]
        for offset, mask, value in dark:
            p += ["e_lbz r0,0x%X(%s)" % (0x8 + offset, mbreg),
                  "e_andi. r0,r0,0x%02X" % (~mask & 0xFF)]
            if value:
                p += ["e_or2i r0,0x%02X" % value]
            p += ["e_stb r0,0x%X(%s)" % (0x8 + offset, mbreg)]
        p += [("B", "PS_DONE"), ("LBL", rs_label)]
        for offset, mask, value in rs:
            p += ["e_lbz r0,0x%X(%s)" % (0x8 + offset, mbreg),
                  "e_andi. r0,r0,0x%02X" % (~mask & 0xFF)]
            if value:
                p += ["e_or2i r0,0x%02X" % value]
            p += ["e_stb r0,0x%X(%s)" % (0x8 + offset, mbreg)]
        p += [("B", "PS_DONE"), ("LBL", nf)]
    p += [("LBL", "PS_DONE")]
    return p


def retained_latch_body():
    p = ["e_lbz r7,0x3d0f(r7)", "e_stwu r1,-0x10(r1)",
         "e_stw r0,0x4(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0xC(r1)"]
    p += LDR("r3", SCR) + magic_check("r3") + [
          ("BNE", "RL_DONE"), "e_lbz r0,0x4(r3)",
          "se_cmpi r0,0x1", ("BNE", "RL_DONE"),
          "se_li r0,0x1", "e_stb r0,0xE(r3)", "e_or2i r7,0x44",
          ("LBL", "RL_DONE"), "e_lwz r0,0x4(r1)",
          "e_lwz r3,0x8(r1)", "e_lwz r4,0xC(r1)",
          "e_add16i r1,r1,0x10", ("BRRET",)]
    return p


def retained_pcm_body():
    p = ["e_stwu r1,-0x10(r1)", "e_stw r5,0x8(r1)", "e_stw r6,0xC(r1)"]
    p += LDR("r5", SCR) + ["e_lwz r6,0x0(r5)",
          "e_lis r5,0x%04X" % (MAGIC >> 16),
          "e_or2i r5,0x%04X" % (MAGIC & 0xFFFF), "cmplw r6,r5",
          ("BNE", "RP_DONE")]
    p += LDR("r5", SCR) + ["e_lbz r6,0x4(r5)", "se_cmpi r6,0x1",
          ("BNE", "RP_DONE"), "se_li r6,0x1", "e_stb r6,0xF(r5)",
          "se_li r4,0x1", ("LBL", "RP_DONE"), "e_lwz r5,0x8(r1)",
          "e_lwz r6,0xC(r1)", "e_add16i r1,r1,0x10", ("BREXT", "HAL")]
    return p


def pseudo_rfa_rx_body():
    """Inject only native LOCK/release, then enter pseudo-RS presentation."""
    p = ["e_stwu r1,-0x30(r1)", "e_stwu r1,-0x10(r1)",
         "e_stw r0,0xC(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)"]
    p += LDR("r3", SCR) + magic_check("r3") + [
         ("BNE", "PR_DONE"), "e_lbz r0,0x7(r3)",
         "se_cmpi r0,0x%X" % RFA_LOCK, ("BEQ", "PR_PRESS"),
         "se_cmpi r0,0x%X" % RFA_RELEASE, ("BEQ", "PR_WAIT_LOCK"),
         "se_cmpi r0,0x%X" % RFA_RELEASE_WAIT, ("BEQ", "PR_WAIT_RELEASE"),
         ("B", "PR_DONE"), ("LBL", "PR_PRESS"),
         "e_lbz r0,0x14(r3)", "se_cmpi r0,0x1", ("BNE", "PR_DONE"),
         "e_li r0,0x41", "e_stb r0,0x0(r1)",
         "e_li r0,0x%X" % RFA_RELEASE, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", ("B", "PR_PUBLISH"),
         ("LBL", "PR_WAIT_LOCK"), "e_lbz r0,0x14(r3)",
         "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
         "e_cmpl16i. r0,0x%X" % RFA_EVENT_TIMEOUT, ("BGE", "PR_FAIL")]
    p += LDR("r4", RKE_CODE) + ["e_lhz r0,0x0(r4)",
         "e_cmpl16i. r0,0x41", ("BNE", "PR_DONE")]
    p += LDR("r3", SCR) + ["se_li r0,0x0", "e_stb r0,0x0(r1)",
         "e_li r0,0x%X" % RFA_RELEASE_WAIT, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", ("B", "PR_PUBLISH"),
         ("LBL", "PR_WAIT_RELEASE"), "e_lbz r0,0x14(r3)",
         "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
         "e_cmpl16i. r0,0x%X" % RFA_EVENT_TIMEOUT, ("BGE", "PR_FAIL")]
    p += LDR("r4", RKE_CODE) + ["e_lhz r0,0x0(r4)",
         "e_cmpl16i. r0,0x0", ("BNE", "PR_DONE")]
    p += LDR("r3", SCR) + ["e_li r0,0x%X" % PSEUDO_DARK,
         "e_stb r0,0x7(r3)", "se_li r0,0x0", "e_stb r0,0x14(r3)",
         ("B", "PR_DONE"), ("LBL", "PR_FAIL")]
    p += clear_hold() + [("B", "PR_DONE"), ("LBL", "PR_PUBLISH")]
    p += LDR("r4", RKE_IMG) + [
         "e_lbz r0,0x0(r4)", "e_andi. r0,r0,0xF1", "e_or2i r0,0x0A",
         "e_stb r0,0x0(r4)", "e_lbz r0,0x3(r4)",
         "e_or2i r0,0x01", "e_stb r0,0x3(r4)"]
    p += LDR("r3", TRIGGER_FOB_ID) + ["e_lbz r0,0x0(r3)",
         "e_stb r0,0x4(r4)", "e_lbz r0,0x6(r4)",
         "e_andi. r0,r0,0xC0", "e_or2i r0,0x20", "e_stb r0,0x6(r4)",
         "e_lbz r0,0x0(r1)", "e_stb r0,0x7(r4)"]
    for event, mask in ((RFA_ARRIVED, 0x80), (RFA_RKE_GROUP_EVENT, 0x08),
                        (RFA_MS100_GROUP_EVENT, 0x20), (RFA_KV_EVENT, 0x80),
                        (RFA_PKEY_EVENT, 0x80), (RKE_ANNOUNCE, 0x20),
                        (PKEY_ANNOUNCE, 0x20)):
        p += LDR("r4", event) + ["e_lbz r0,0x0(r4)",
              "e_or2i r0,0x%02X" % mask, "e_stb r0,0x0(r4)"]
    p += [("LBL", "PR_DONE"), "e_lwz r4,0x4(r1)",
          "e_lwz r3,0x8(r1)", "e_lwz r0,0xC(r1)",
          "e_add16i r1,r1,0x10", ("BRRET",)]
    return p


def pwpck_body():
    """Commit PCM value 5 as BCM-internal PwPck 8 only in pseudo mode."""
    p = ["e_stwu r1,-0x20(r1)", "e_stw r0,0x8(r1)",
         "e_stw r4,0xC(r1)", "e_stw r5,0x10(r1)"]
    p += LDR("r4", SCR) + [
        "e_lwz r0,0x0(r4)",
        "e_lis r5,0x%04X" % (MAGIC >> 16),
        "e_or2i r5,0x%04X" % (MAGIC & 0xFFFF),
        "cmplw r0,r5", ("BNE", "PWPCK_STORE"),
        "e_lbz r0,0x7(r4)", "e_cmpli cr0,r0,0x%X" % PSEUDO_DARK,
        ("BLT", "PWPCK_STORE"),
        "se_cmpi r3,0x5", ("BNE", "PWPCK_STORE"),
        "se_li r3,0x8",
        ("LBL", "PWPCK_STORE"),
        "e_lwz r0,0x8(r1)", "e_lwz r4,0xC(r1)",
        "e_lwz r5,0x10(r1)", "e_add16i r1,r1,0x20",
        "e_stb r3,0x23A(r31)", ("BRRET",)]
    return p


def latch_body():
    p = ["e_lbz r7,0x3d0f(r7)", "e_stwu r1,-0x10(r1)",
         "e_stw r0,0x4(r1)", "e_stw r3,0x8(r1)", "e_stw r4,0xC(r1)"]
    p += LDR("r3", SCR) + magic_check("r3")
    p += [("BNE", "LATCH_DONE"), "e_lbz r0,0x4(r3)",
          "se_cmpi r0,0x1", ("BNE", "LATCH_DONE"),
          "se_li r0,0x1", "e_stb r0,0xE(r3)",
          "e_lhz r0,0xA(r3)", "e_addi r0,r0,0x1", "e_sth r0,0xA(r3)",
          "e_cmpl16i. r0,0x%X" % HOOK_TIMEOUT, ("BGE", "LATCH_TIMEOUT"),
          "e_or2i r7,0x44", ("B", "LATCH_DONE"),
          ("LBL", "LATCH_TIMEOUT"), "se_li r0,0x0", "e_stb r0,0x4(r3)",
          "e_stw r0,0x0(r3)",
          ("LBL", "LATCH_DONE"), "e_lwz r0,0x4(r1)",
          "e_lwz r3,0x8(r1)", "e_lwz r4,0xC(r1)",
          "e_add16i r1,r1,0x10", ("BRRET",)]
    return p


def pcm_body():
    p = ["e_stwu r1,-0x10(r1)", "e_stw r5,0x8(r1)", "e_stw r6,0xC(r1)"]
    p += LDR("r5", SCR) + ["e_lwz r6,0x0(r5)",
                            "e_lis r5,0x%04X" % (MAGIC >> 16),
                            "e_or2i r5,0x%04X" % (MAGIC & 0xFFFF),
                            "cmplw r6,r5", ("BNE", "PCM_DONE")]
    p += LDR("r5", SCR) + ["e_lbz r6,0x4(r5)", "se_cmpi r6,0x1",
                             ("BNE", "PCM_DONE"), "se_li r6,0x1",
                             "e_stb r6,0xF(r5)", "e_lhz r6,0xC(r5)",
                             "e_addi r6,r6,0x1", "e_sth r6,0xC(r5)",
                             "e_cmpl16i. r6,0x%X" % HOOK_TIMEOUT,
                             ("BGE", "PCM_TIMEOUT"), "se_li r4,0x1",
                             ("B", "PCM_DONE"), ("LBL", "PCM_TIMEOUT"),
                             "se_li r6,0x0", "e_stb r6,0x4(r5)",
                             "e_stw r6,0x0(r5)",
                             ("LBL", "PCM_DONE"), "e_lwz r5,0x8(r1)",
                             "e_lwz r6,0xC(r1)", "e_add16i r1,r1,0x10",
                             ("BREXT", "HAL")]
    return p


def controller_body():
    """Wait for both holds, then issue one bounded dual-contact pulse."""
    p = ["e_stwu r1,-0x20(r1)", "e_stw r0,0x8(r1)",
         "e_stw r3,0xC(r1)", "e_stw r4,0x10(r1)"]
    p += LDR("r3", SCR) + magic_check("r3") + [("BNE", "CTRL_RESTORE")]
    p += ["e_lbz r0,0x7(r3)", "se_cmpi r0,0x1", ("BEQ", "CTRL_PRE"),
          "se_cmpi r0,0x2", ("BEQ", "CTRL_CONTACT"), ("B", "CTRL_RESTORE"),
          ("LBL", "CTRL_PRE")]
    # Revalidate all prerequisites immediately before generating the contact.
    p += LDR("r4", IGN) + ["e_lbz r0,0x0(r4)",
                                "e_cmpli cr0,r0,0x6", ("BLT", "CTRL_CLEAR")]
    p += LDR("r4", PWPCK) + ["e_lbz r0,0x0(r4)",
                                  "se_cmpi r0,0x5", ("BNE", "CTRL_CLEAR")]
    p += LDR("r4", RKE_IMG + 1) + ["e_lbz r0,0x0(r4)",
                                        "e_andi. r0,r0,0x80", ("BEQ", "CTRL_CLEAR")]
    p += LDR("r4", DOOR_CS + 0xC) + ["e_lbz r0,0x0(r4)",
                                          "e_andi. r0,r0,0x80", ("BEQ", "CTRL_CLEAR")]
    # Never convert a real/stuck single contact into a synthetic dual contact.
    p += ["e_andi. r0,r7,0x6000", ("BNE", "CTRL_RESET_CONFIRM")]
    p += LDR("r4", CONTACTS) + ["e_lbz r0,0x0(r4)",
                                    "e_andi. r0,r0,0xC0", ("BNE", "CTRL_RESET_CONFIRM")]
    p += ["e_lbz r0,0xE(r3)", "se_cmpi r0,0x1", ("BNE", "CTRL_RESET_CONFIRM"),
          "e_lbz r0,0xF(r3)", "se_cmpi r0,0x1", ("BNE", "CTRL_RESET_CONFIRM"),
          # Consume both observations. Each subsequent confirmation therefore
          # requires both hooks to run again after this controller tick.
          "se_li r0,0x0", "e_stb r0,0xE(r3)", "e_stb r0,0xF(r3)",
          "e_lbz r0,0x10(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x10(r3)",
          "e_cmpli cr0,r0,0x%X" % PREHOLD_CONFIRM, ("BLT", "CTRL_RESTORE"),
          "se_li r0,0x0", "e_stb r0,0x10(r3)", "e_sth r0,0x12(r3)",
          "e_li r0,0x%X" % CONTACT, "e_stb r0,0x7(r3)", ("B", "CTRL_RESTORE"),
          ("LBL", "CTRL_RESET_CONFIRM"), "se_li r0,0x0",
          "e_stb r0,0xE(r3)", "e_stb r0,0xF(r3)", "e_stb r0,0x10(r3)",
          ("B", "CTRL_RESTORE"), ("LBL", "CTRL_CONTACT")]
    # During CONTACT, RemoteStart/key removal and a physical raw-contact
    # remain valid local escapes. Do not test the decoded/debounced contact image
    # here: it reflects our own synthetic pulse. Likewise, do not require the
    # outgoing engine bit after ignition begins changing Off; that transiently
    # drops before the held physical outputs have stabilized.
    p += LDR("r4", RKE_IMG + 7) + ["e_lbz r0,0x0(r4)",
                                        "e_andi. r0,r0,0x0F", "se_cmpi r0,0x8",
                                        ("BEQ", "CTRL_CANCEL")]
    p += LDR("r4", RKE_IMG + 1) + ["e_lbz r0,0x0(r4)",
                                        "e_andi. r0,r0,0x80", ("BEQ", "CTRL_CLEAR")]
    p += ["e_andi. r0,r7,0x6000", ("BNE", "CTRL_CLEAR")]
    p += ["e_lhz r0,0x12(r3)", "e_addi r0,r0,0x1", "e_sth r0,0x12(r3)",
          "e_or2i r7,0x%04X" % CONTACT_MASK,
          "e_cmpl16i. r0,0x%X" % CONTACT_DURATION, ("BLT", "CTRL_RESTORE"),
          "se_li r0,0x0", "e_stb r0,0x14(r3)",
          "e_li r0,0x%X" % DOOR_OPEN, "e_stb r0,0x7(r3)",
          ("B", "CTRL_RESTORE"), ("LBL", "CTRL_CANCEL"),
          ("LBL", "CTRL_CLEAR")]
    p += clear_hold() + [("LBL", "CTRL_RESTORE"),
                         "e_lwz r0,0x8(r1)", "e_lwz r3,0xC(r1)",
                         "e_lwz r4,0x10(r1)", "e_add16i r1,r1,0x20",
                         "e_lis r6,0x4000", ("BRRET",)]
    return p


def rs_doubleclick_body():
    """Enable lockless native RS, but never consume pseudo-mode shutdown RS."""
    p = ["e_stwu r1,-0x10(r1)", "e_stw r3,0xC(r1)"]
    p += LDR("r3", RS_EXIT_INHIBIT) + [
         "e_lbz r0,0x0(r3)", "se_cmpi r0,0x0", ("BNE", "RS_DC_PASS")]
    p += LDR("r3", SCR) + ["e_lwz r0,0x0(r3)",
         "e_lis r3,0x%04X" % (MAGIC >> 16),
         "e_or2i r3,0x%04X" % (MAGIC & 0xFFFF), "cmplw r0,r3",
         ("BEQ", "RS_DC_PASS")]
    p += LDR("r3", RS_SESSION_LATCH) + [
         "e_lbz r3,0x0(r3)", "e_andi. r3,r3,0x80", ("BNE", "RS_DC_PASS"),
         # Replay both displaced instructions before inspecting enum 8.
         "se_lhz r0,0x2(r4)", "se_andi r0,0xF",
         "se_cmpi r0,0x8", ("BNE", "RS_DC_DONE"), "se_li r0,0x1",
         ("B", "RS_DC_DONE"), ("LBL", "RS_DC_PASS"),
         "se_lhz r0,0x2(r4)", "se_andi r0,0xF",
         ("LBL", "RS_DC_DONE"), "e_lwz r3,0xC(r1)",
         "e_add16i r1,r1,0x10", ("BRRET",)]
    return p


def rfa_rx_body():
    """Continue the real trigger LOCK with native RS08/RS18/release states."""
    # Replay the displaced APP_rx_unpack_main prologue instruction first, then
    # add a balanced private frame so the function's original stack remains
    # exactly as expected when control returns at 0x48C72. Stack +0 holds the
    # command byte while r0 is reused to replace the other RX fields.
    p = ["e_stwu r1,-0x30(r1)",
         "e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)",
         "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)"]
    p += LDR("r3", SCR) + magic_check("r3") + [
         ("BNE", "RFA_RX_DONE"),
         "e_lbz r0,0x7(r3)", "se_cmpi r0,0x%X" % RFA_LOCK,
         ("BEQ", "RFA_PRESS"),
         "se_cmpi r0,0x%X" % RFA_RELEASE, ("BEQ", "RFA_WAIT_LOCK_COMMIT"),
         "se_cmpi r0,0x%X" % RFA_RELEASE_WAIT, ("BEQ", "RFA_WAIT_RELEASE_COMMIT"),
         "se_cmpi r0,0x%X" % MANUAL_RS_WAIT, ("BEQ", "RFA_WAIT_MANUAL_RS"),
         "se_cmpi r0,0x%X" % PWPCK_2, ("BEQ", "RFA_WAIT_SESSION"),
         "se_cmpi r0,0x%X" % PWPCK_4, ("BEQ", "RFA_WAIT_SESSION"),
         "se_cmpi r0,0x%X" % PWPCK_8, ("BEQ", "RFA_WAIT_SESSION"),
         "se_cmpi r0,0x%X" % MANUAL_RELEASE_WAIT, ("BEQ", "RFA_WAIT_MANUAL_RELEASE"),
         ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_PRESS"),
         "e_lbz r0,0x14(r3)", "se_cmpi r0,0x1", ("BNE", "RFA_RX_DONE"),
         "e_li r0,0x41", "e_stb r0,0x0(r1)",
         "e_li r0,0x%X" % RFA_RELEASE, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", ("B", "RFA_PUBLISH"),
         ("LBL", "RFA_WAIT_LOCK_COMMIT"),
         "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
         "e_cmpl16i. r0,0x%X" % RFA_EVENT_TIMEOUT, ("BGE", "RFA_FAIL")]
    p += LDR("r4", RKE_CODE) + [
         "e_lhz r0,0x0(r4)", "e_cmpl16i. r0,0x41", ("BNE", "RFA_RX_DONE")]
    p += LDR("r3", SCR) + [
         "se_li r0,0x0", "e_stb r0,0x0(r1)",
         "e_li r0,0x%X" % RFA_RELEASE_WAIT, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", ("B", "RFA_PUBLISH"),
         ("LBL", "RFA_WAIT_RELEASE_COMMIT"),
         "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
         "e_cmpl16i. r0,0x%X" % RFA_EVENT_TIMEOUT, ("BGE", "RFA_FAIL")]
    p += LDR("r4", RKE_CODE) + [
         "e_lhz r0,0x0(r4)", "e_cmpl16i. r0,0x0", ("BNE", "RFA_RX_DONE")]
    p += LDR("r3", SCR) + [
         "e_li r0,0x%X" % MANUAL_RS_WAIT, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", "e_sth r0,0x16(r3)",
         ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_WAIT_MANUAL_RS"),
         "e_lhz r0,0x16(r3)", "e_addi r0,r0,0x1", "e_sth r0,0x16(r3)",
         "e_cmpl16i. r0,0x%X" % RS_ACCEPT_TIMEOUT, ("BGE", "RFA_CANCEL")]
    p += LDR("r4", RS_VERDICT) + [
         "e_lbz r0,0x0(r4)", "se_cmpi r0,0x1", ("BNE", "RFA_RX_DONE")]
    # Sample the three hidden session-latch prerequisites exactly once at the
    # OEM verdict edge. Bits are later encoded as a 10..17 s timeout visible in
    # candump without modifying any transmitted payload.
    p += LDR("r3", SCR) + ["se_li r0,0x0", "e_stb r0,0x1A(r3)"]
    p += LDR("r4", IMMO_TARGET_STATUS) + [
         "e_lbz r0,0x0(r4)", "se_cmpi r0,0x1", ("BNE", "DIAG_NO_E1C")]
    p += LDR("r3", SCR) + ["e_lbz r0,0x1A(r3)", "e_or2i r0,0x1",
                            "e_stb r0,0x1A(r3)", ("LBL", "DIAG_NO_E1C")]
    p += LDR("r4", PATS_MODE) + [
         "e_lbz r0,0x0(r4)", "se_cmpi r0,0x2", ("BNE", "DIAG_NO_E5")]
    p += LDR("r3", SCR) + ["e_lbz r0,0x1A(r3)", "e_or2i r0,0x2",
                            "e_stb r0,0x1A(r3)", ("LBL", "DIAG_NO_E5")]
    p += LDR("r4", PATS_FLAGS) + [
         "e_lwz r0,0x0(r4)", "se_btsti r0,0x7", ("BEQ", "DIAG_NO_D88")]
    p += LDR("r3", SCR) + ["e_lbz r0,0x1A(r3)", "e_or2i r0,0x4",
                            "e_stb r0,0x1A(r3)", ("LBL", "DIAG_NO_D88"),
         "e_li r0,0x%X" % PWPCK_2, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x19(r3)", "e_sth r0,0x16(r3)",
         ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_WAIT_SESSION"),
         "e_lhz r0,0x16(r3)", "e_addi r0,r0,0x1", "e_sth r0,0x16(r3)",
         "e_sth r0,0x0(r1)", "e_li r4,0x3E8",
         "e_lbz r0,0x1A(r3)", "e_andi. r0,r0,0x1", ("BEQ", "DIAG_NO_BIT0"),
         "e_add16i r4,r4,0x64", ("LBL", "DIAG_NO_BIT0"),
         "e_lbz r0,0x1A(r3)", "e_andi. r0,r0,0x2", ("BEQ", "DIAG_NO_BIT1"),
         "e_add16i r4,r4,0xC8", ("LBL", "DIAG_NO_BIT1"),
         "e_lbz r0,0x1A(r3)", "e_andi. r0,r0,0x4", ("BEQ", "DIAG_NO_BIT2"),
         "e_add16i r4,r4,0x190", ("LBL", "DIAG_NO_BIT2"),
         "e_lhz r0,0x0(r1)", "cmplw r0,r4", ("BGE", "RFA_CANCEL")]
    p += LDR("r4", RS_VERDICT) + [
         "e_lbz r0,0x0(r4)", "se_cmpi r0,0x1", ("BNE", "RFA_RX_DONE")]
    p += LDR("r4", RS_SESSION_LATCH) + [
         "e_lbz r0,0x0(r4)", "e_andi. r0,r0,0xC0", ("BEQ", "RFA_RX_DONE")]
    p += LDR("r4", RKE_CODE) + [
         "e_lhz r0,0x0(r4)", "e_cmpl16i. r0,0x0", ("BEQ", "RFA_MANUAL_READY")]
    p += LDR("r3", SCR) + [
         "e_li r0,0x%X" % MANUAL_RELEASE_WAIT, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_WAIT_MANUAL_RELEASE"),
         "e_lbz r0,0x14(r3)", "e_add16i r0,r0,0x1", "e_stb r0,0x14(r3)",
         "e_cmpl16i. r0,0x%X" % RFA_EVENT_TIMEOUT, ("BGE", "RFA_CANCEL")]
    p += LDR("r4", RKE_CODE) + [
         "e_lhz r0,0x0(r4)", "e_cmpl16i. r0,0x0", ("BNE", "RFA_RX_DONE"),
         ("LBL", "RFA_MANUAL_READY")]
    p += LDR("r3", SCR) + [
         "e_li r0,0x%X" % HOLDING, "e_stb r0,0x7(r3)",
         "se_li r0,0x0", "e_stb r0,0x14(r3)", "e_sth r0,0x16(r3)",
         ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_CANCEL")]
    p += rs_cancel_writes()
    p += [("LBL", "RFA_FAIL")] + LDR("r3", SCR) + [
         # Clearing magic and hold makes both independent output hooks release.
         "se_li r0,0x0", "e_stb r0,0x4(r3)", "e_stb r0,0x7(r3)",
         "e_stw r0,0x0(r3)", ("B", "RFA_RX_DONE"),
         ("LBL", "RFA_PUBLISH")]

    # Replace fields deterministically. OR-only injection could turn a stale
    # enum 2 into enum 3 and leave stale KV high bits in d6.
    p += LDR("r4", RKE_IMG) + [
         "e_lbz r0,0x0(r4)", "e_andi. r0,r0,0xF1", "e_or2i r0,0x0A",
         "e_stb r0,0x0(r4)",
         "e_lbz r0,0x3(r4)", "e_or2i r0,0x01", "e_stb r0,0x3(r4)"]
    p += LDR("r3", TRIGGER_FOB_ID) + [
         "e_lbz r0,0x0(r3)", "e_stb r0,0x4(r4)",
         "e_lbz r0,0x6(r4)", "e_andi. r0,r0,0xC0", "e_or2i r0,0x20",
         "e_stb r0,0x6(r4)",
         "e_lbz r0,0x0(r1)", "e_stb r0,0x7(r4)"]

    # APP_rx_unpack_main and APP_signal_process each have an outer event gate
    # before their per-signal flag. The first vehicle run proved that setting
    # only the inner 0x40007B17/19 bits is insufficient: no native 0x3A lock
    # command or strobe appeared and the bounded wait released the holds.
    events = ((RFA_ARRIVED, 0x80),
              (RFA_RKE_GROUP_EVENT, 0x08),
              (RFA_MS100_GROUP_EVENT, 0x20),
              (RFA_KV_EVENT, 0x80),
              (RFA_PKEY_EVENT, 0x80))
    for event, mask in events:
        p += LDR("r4", event) + [
             "e_lbz r0,0x0(r4)", "e_or2i r0,0x%02X" % mask,
             "e_stb r0,0x0(r4)"]
    # APP_rs_announce_consumer derives 0x400095E1/E2 from bit-2 of
    # 0x40003F53/54. Publish both dirty channels explicitly: PKeyId remains 2
    # across synthetic edges, so relying only on value-change propagation can
    # leave E2 zero even though central locking consumed the command.
    for announce in (RKE_ANNOUNCE, PKEY_ANNOUNCE):
        p += LDR("r4", announce) + [
             "e_lbz r0,0x0(r4)", "e_or2i r0,0x20",
             "e_stb r0,0x0(r4)"]
    p += [("LBL", "RFA_RX_DONE"),
          "e_lwz r4,0x4(r1)", "e_lwz r3,0x8(r1)",
          "e_lwz r0,0xC(r1)", "e_add16i r1,r1,0x10", ("BRRET",)]
    return p


def pd13_body():
    """Invert sampled PD13 only during the synthetic door-open phase.

    The physical sampler debounces PCR61/PD13 into 0x40003AA4 bit5. This
    hook runs at the normal switch-repack boundary, after sampling and before
    OEM consumers. r24/r25 are first defined later in this routine; r26 is the
    displaced destination-base load and is replayed before returning.
    """
    p = LDR("r26", SCR) + [
        "e_lwz r25,0x0(r26)",
        "e_lis r24,0x%04X" % (MAGIC >> 16),
        "e_or2i r24,0x%04X" % (MAGIC & 0xFFFF),
        "cmplw r25,r24", ("BNE", "PD13_DONE"),
        "e_lbz r25,0x7(r26)", "se_cmpi r25,0x%X" % DOOR_OPEN,
        ("BNE", "PD13_DONE")]
    p += LDR("r26", 0x40003AA4) + [
        "e_lbz r25,0x0(r26)", "e_xori r25,r25,0x20",
        "e_stb r25,0x0(r26)",
        ("LBL", "PD13_DONE"),
        # Displaced instruction at 0x50736.
        "e_lis r26,0x4000", ("BRRET",)]
    return p


def scl_native_view_body():
    """Present CB1.b7 to SCL before pseudo forces internal ignition Off."""
    p = [
        # Displaced OEM load; r4 must remain the resulting byte.
        "e_lbz r4,0x3CB1(r4)",
        "e_stwu r1,-0x10(r1)", "e_stw r0,0x4(r1)",
        "e_stw r3,0x8(r1)", "e_stw r5,0xC(r1)"]
    p += LDR("r3", SCR) + [
        "e_lwz r0,0x0(r3)",
        "e_lis r5,0x%04X" % (MAGIC >> 16),
        "e_or2i r5,0x%04X" % (MAGIC & 0xFFFF),
        "cmplw r0,r5", ("BNE", "SCLV_DONE"),
        "e_lbz r0,0x7(r3)", "e_cmpli cr0,r0,0x%X" % CONTACT,
        ("BLT", "SCLV_DONE"), "e_or2i r4,0x80",
        ("LBL", "SCLV_DONE"),
        "e_lwz r0,0x4(r1)", "e_lwz r3,0x8(r1)",
        "e_lwz r5,0xC(r1)", "e_add16i r1,r1,0x10",
        ("BRRET",)]
    return p


def disassemble_blob(address, blob):
    listing = base.program.getListing(); memory = base.program.getMemory()
    end = address + len(blob) - 1
    listing.clearCodeUnits(base.A(address), base.A(end), False)
    memory.setBytes(base.A(address), base.jb(blob))
    base.DisassembleCommand(base.A(address), base.AddressSet(base.A(address), base.A(end)), True).applyTo(base.program)
    insns = list(listing.getInstructions(base.AddressSet(base.A(address), base.A(end)), True))
    decoded = b"".join(bytes(int(x) & 0xFF for x in ins.getBytes()) for ins in insns)
    require(decoded == blob, "round-trip mismatch at 0x%X" % address)
    return [{"addr": ins.getAddress().getOffset(),
             "bytes": bytes(int(x) & 0xFF for x in ins.getBytes()).hex(),
             "text": str(ins)} for ins in insns]


def main():
    os.makedirs(HERE, exist_ok=True)
    c2_body = ["e_stwu r1,-0x10(r1)", "e_stw r0,0xC(r1)",
               "e_stw r3,0x8(r1)", "e_stw r4,0x4(r1)"]
    c2_body += accfix_core("r29")
    c2_body += pseudo_gate_body("r29")
    c2_body += pseudo_ms_body("r29")
    c2_body += base.tail(["se_extzh r7", "se_sth r7,0x0(r29)"])
    c2, e2 = base.build(CAVE2, c2_body, RET2, {})
    cpw, epw = base.build(PWPCK_CAVE, pwpck_body(), PWPCK_RET, {})
    cs1, es1 = base.build(SHUTDOWN_CAVE1, shutdown_cave1_body(), RET1, {})
    cdc, edc = base.build(RS_DOUBLECLICK_CAVE, rs_doubleclick_body(),
                           RS_DOUBLECLICK_RET, {})
    scl_view_builds = []
    for idx, (cave, hook, ret) in enumerate(zip(
            SCL_VIEW_CAVES, SCL_VIEW_HOOKS, SCL_VIEW_RETS), 1):
        blob, end = base.build(cave, scl_native_view_body(), ret, {})
        scl_view_builds.append(("scl_view%d" % idx, cave, blob, end,
                                hook, OEM_SCL_VIEW, cave + 0x80))
    cl, el = base.build(LATCH_CAVE, retained_latch_body(), LATCH_RET, {})
    cp, ep = base.build(PCM_CAVE, retained_pcm_body(), 0, {"HAL": PCM_RET})
    cc, ec = base.build(CTRL_CAVE, controller_body(), CTRL_RET, {})
    cr, er = base.build(RFA_RX_CAVE, pseudo_rfa_rx_body(), RFA_RX_RET, {})
    cd, ed = base.build(PD13_CAVE, pd13_body(), PD13_RET, {})
    builds = [
        ("cave2", CAVE2, c2, e2, H2, OEM_H2, 0x118000),
        ("pwpck", PWPCK_CAVE, cpw, epw, PWPCK_HOOK, OEM_PWPCK, 0x11A100),
        ("shutdown1", SHUTDOWN_CAVE1, cs1, es1, H1, OEM_H1, 0x11A600),
        ("rs_doubleclick", RS_DOUBLECLICK_CAVE, cdc, edc,
         RS_DOUBLECLICK_HOOK, OEM_RS_DOUBLECLICK, 0x11B100),
    ] + scl_view_builds + [
        ("latch", LATCH_CAVE, cl, el, LATCH_HOOK, OEM_LATCH, 0x11D100),
        ("pcm", PCM_CAVE, cp, ep, PCM_HOOK, OEM_PCM, 0x11D200),
        ("controller", CTRL_CAVE, cc, ec, CTRL_HOOK, OEM_CTRL, 0x11D400),
        ("rfa_rx", RFA_RX_CAVE, cr, er, RFA_RX_HOOK, OEM_RFA_RX, 0x11D900),
        ("pd13", PD13_CAVE, cd, ed, PD13_HOOK, OEM_PD13, 0x11DA00),
    ]
    hooks = {hook: cave for _n, cave, _b, _e, hook, _o, _l in builds}
    hook_bytes = {address: base.asm1(address, "e_b 0x%X" % target)
                  for address, target in hooks.items()}
    for address, encoded in hook_bytes.items():
        require(len(encoded) == 4, "hook length at 0x%X" % address)
    for name, address, blob, end, _hook, _oem, limit in builds:
        require(address < end <= limit, "%s cave overrun 0x%X > 0x%X" % (name, end, limit))
    spans = sorted((address, end, name) for name, address, _b, end, _h, _o, _l in builds)
    for left, right in zip(spans, spans[1:]):
        require(left[1] <= right[0], "cave overlap %s/%s" % (left[2], right[2]))

    context = base.program.getProgramContext()
    ctxreg = base.program.getLanguage().getContextBaseRegister()
    vle = base.RegisterValue(ctxreg, base.BigInteger("20000000", 16), base.BigInteger("FFFFFFFF", 16))
    blobs = {}
    tx = base.program.startTransaction("stage2 hold + ignition-Off cave round-trip")
    try:
        for name, address, blob, end, hook, oem, _limit in builds:
            base.program.getListing().clearCodeUnits(base.A(address), base.A(end + 3), False)
            context.setRegisterValue(base.A(address), base.A(address + len(blob) - 1), vle)
            item = {"cave_addr": address, "cave_end": end, "cave_len": len(blob),
                    "cave": list(blob), "disassembly": disassemble_blob(address, blob)}
            base.program.getListing().clearCodeUnits(base.A(hook), base.A(hook + 3), False)
            context.setRegisterValue(base.A(hook), base.A(hook + 3), vle)
            item.update({"hook_addr": hook, "hook": list(hook_bytes[hook]),
                         "oem_hook": list(oem),
                         "hook_disassembly": disassemble_blob(hook, hook_bytes[hook])})
            blobs[name] = item
            print("%-8s 0x%06X..0x%06X %4dB" % (name, address, end, len(blob)))
        rs_state_bytes = base.asm1(RS_STATE_TARGET, "se_li r0,0x2")
        require(len(rs_state_bytes) == 2, "RS state target instruction width")
        base.program.getListing().clearCodeUnits(base.A(RS_STATE_TARGET),
                                                 base.A(RS_STATE_TARGET + 1), False)
        context.setRegisterValue(base.A(RS_STATE_TARGET), base.A(RS_STATE_TARGET + 1), vle)
        direct_edits = [{"name": "rs_state6_to_state2",
                         "address": RS_STATE_TARGET,
                         "expected": list(OEM_RS_STATE),
                         "data": list(rs_state_bytes),
                         "disassembly": disassemble_blob(RS_STATE_TARGET, rs_state_bytes)}]
    finally:
        base.program.endTransaction(tx, False)

    payload = {"target": "JV6T-14C094-AD",
               "kind": "acc-fix-plus-lock-ignoff-native-lock-pseudo-rs-retained-run",
               "acc_fix": {
                   "enabled": True,
                   "frame": "HS-CAN 0x030",
                   "mailbox_cs": 0xFFFC0080,
                   "hooks": [H1, H2],
                   "press_latch": 0x40011000,
                   "pcm_status_0c0_d0": 0x40000707,
                   "stored_speed_060_d6": 0x40000705,
                   "resume_condition": "(0x0C0_d0 & 0x48) != 0 and 0x060_d6 != 0",
                   "res_plus_source": "d1 bit6",
                   "resume_target": "d5 bit5",
                   "set_plus_target": "d5 bit7",
                   "lim_source": "d1 bit5",
                   "lim_target": "d6[6:5]=0b10",
                   "edge_latched": True},
               "magic": MAGIC, "scratch_start": SCR, "scratch_end": SCR + 28,
               "prehold_confirm": PREHOLD_CONFIRM,
               "contact_duration": CONTACT_DURATION,
               "contact_mask": CONTACT_MASK,
               "shutdown_suppress": {"frame": "0x150", "mailbox_cs": 0xFFFC00A0,
                                     "byte": 2, "from": 6, "to": 0,
                                     "active_from_phase": CONTACT,
                                     "upper_bits_preserved": True,
                                     "hooks": [H1, H2]},
               "door_input": {"pad": "PD13", "pcr": 61,
                              "sample_cell": 0x40003AA4, "mask": 0x20,
                              "hook": PD13_HOOK,
                              "open_frames": DOOR_OPEN_FRAMES,
                              "close_frames": DOOR_CLOSE_FRAMES,
                              "clock": "complete OEM 0x080 periods",
                              "payload_gate": None},
               "rfa_event_timeout": RFA_EVENT_TIMEOUT,
               "native_lock": {"synthetic_commands": [0x41, 0x00],
                               "trigger_fob_id": "physical-fob-authenticated",
                               "after_pd13_cycle": True,
                               "then_phase": PSEUDO_DARK},
               "pseudo_rs": {"network": "MS-CAN",
                             "dark_phase": PSEUDO_DARK,
                             "hold_phase": PSEUDO_HOLD,
                             "dark_cycles": PSEUDO_DARK_CYCLES,
                             "clock_mailbox_cs": 0xFFFC40D0,
                             "frames": [[cs, dark, rs]
                                        for cs, dark, rs in PSEUDO_FRAMES],
                             "masked_frames": [[cs, dark, rs]
                                               for cs, dark, rs in PSEUDO_MASKED_FRAMES],
                             "door_frame": "OEM pass-through; PD13 input hook owns door/audio transition",
                             "source": "mscan_remotestart_minimal.log plus pseudo2 coherence correction",
                             "oem_live_frames": [0x295, 0x2A0]},
               "release": ["committed RFA RemoteStart enum 8 in pseudo phase",
                           "internal BCM ignition status >= 6 in pseudo phase"],
               "ignored_release": ["DDM unlock", "driver-door open"],
               "timed_release": None,
               "scl_native_view": {
                   "global_cell": 0x40003CB1, "global_cell_unchanged": True,
                   "bit": 7, "active_from_phase": CONTACT,
                   "hooks": list(SCL_VIEW_HOOKS),
                   "returns": list(SCL_VIEW_RETS),
                   "scope": "three SCL-supervisor reads only",
                   "non_pseudo_passthrough": True},
               "scl_safety_diagnostic": None,
               "pwpck_substitution": {
                   "hook": PWPCK_HOOK,
                   "cell": PWPCK,
                   "active_from_phase": PSEUDO_DARK,
                   "received_from": 5,
                   "committed_to": 8,
                   "non_target_passthrough": True,
                   "pcm_hs_wire_traffic_unchanged": True},
               "native_rs_entry": {
                   "mode": "physical RS without prerequisite LOCK",
                   "hook": RS_DOUBLECLICK_HOOK,
                   "accepted_state": 2,
                   "inactive_enum_map": [8, 1],
                   "native_session_passthrough": True,
                   "pseudo_mode_passthrough": True,
                   "pseudo_exit_inhibit": RS_EXIT_INHIBIT,
                   "inhibit_clear": "committed RKE enum returns to zero"},
               "rfa_event_flags": {
                   "frame": {"address": RFA_ARRIVED, "mask": 0x80},
                   "rke_group": {"address": RFA_RKE_GROUP_EVENT, "mask": 0x08},
                   "ms100_group": {"address": RFA_MS100_GROUP_EVENT, "mask": 0x20},
                   "kv": {"address": RFA_KV_EVENT, "mask": 0x80},
                   "pkey": {"address": RFA_PKEY_EVENT, "mask": 0x80}},
               "rfa_lock_masks": {"d0": "replace bits 3:1 with valid outside response",
                                  "d3": "OR 0x01 PKeyId_UB",
                                  "d4": "assign captured trigger PKeyId",
                                  "d6": "preserve bits 7:6; replace KV field with UB 0x20",
                                  "d7": "synthetic 0x41 then 0x00 only"},
               "direct_edits": direct_edits,
               "blobs": blobs}
    out = os.path.join(HERE, "hold_blobs.json")
    with open(out, "w") as stream:
        json.dump(payload, stream, indent=1)
    print("saved", out)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        base.project.close()
