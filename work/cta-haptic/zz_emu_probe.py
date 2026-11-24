#!/usr/bin/env python3
"""Probe: does EmulatorHelper keep VLE context across a taken branch? (debug aid)"""
import os
import json
import pyghidra
import jpype
os.environ["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"
pyghidra.start()
from ghidra.base.project import GhidraProject                    # noqa: E402
from ghidra.program.model.address import AddressSet              # noqa: E402
from ghidra.app.cmd.disassemble import DisassembleCommand        # noqa: E402
from ghidra.program.model.lang import RegisterValue              # noqa: E402
from ghidra.app.emulator import EmulatorHelper                   # noqa: E402
from ghidra.util.task import TaskMonitor                         # noqa: E402
from java.math import BigInteger                                 # noqa: E402

ROOT = "/home/gl/Projects/ford/BCM/Research"
NB = json.load(open(os.path.join(ROOT, "work/cta-haptic/patch_blobs.json")))
JB = jpype.JArray(jpype.JByte)
project = GhidraProject.openProject(os.path.join(ROOT, "ghidra_proj"), "BCM_C1MCA", False)
try:
    program = project.openProgram("/", "flash_merged.bin", False)
    A = program.getAddressFactory().getDefaultAddressSpace().getAddress
    ctxreg = program.getLanguage().getContextBaseRegister()
    print("ctx reg", ctxreg.getName(), ctxreg.getBitLength(), [r.getName() for r in ctxreg.getChildRegisters()])
    pc = program.getProgramContext()
    print("ctx at 0x119102 before:", pc.getRegisterValue(ctxreg, A(0x119102)))
    tid = program.startTransaction("probe")
    try:
        base, blob = NB["cave1"], bytes(NB["c1"])
        end = base + len(blob) - 1
        program.getListing().clearCodeUnits(A(base), A(end), False)
        val = RegisterValue(ctxreg, BigInteger("20000000", 16), BigInteger("FFFFFFFF", 16))
        pc.setRegisterValue(A(base), A(end), val)
        program.getMemory().setBytes(A(base), JB([b if b < 128 else b - 256 for b in blob]))
        DisassembleCommand(A(base), AddressSet(A(base), A(end)), True).applyTo(program)
        print("ctx at 0x119102 after:", pc.getRegisterValue(ctxreg, A(0x119102)))
        for variant in ("defctx", "step"):
            e = EmulatorHelper(program)
            if variant == "defctx":
                pc.setDefaultDisassemblyContext(val)
            e.setBreakpoint(A(NB["ret1"]))
            e.writeRegister("r10", 0xFFFC4290)
            e.writeRegister("r1", 0x4000C000)
            e.writeRegister(e.getPCRegister(), base)
            if variant == "defctx":
                ok = e.run(TaskMonitor.DUMMY)
            else:
                n = 0
                while int(e.getExecutionAddress().getOffset()) != NB["ret1"] and n < 2000:
                    e.setContextRegister(val)
                    ok = e.step(TaskMonitor.DUMMY)
                    n += 1
                    if not ok:
                        break
                print("steps", n)
            print(variant, ok, e.getExecutionAddress(), e.getLastError())
            e.dispose()
    finally:
        program.endTransaction(tid, False)
finally:
    project.close()
