# Combined pseudo-RS + ACC-FIX firmware

This directory contains a separately named `JV6T-14C094-AD` build that combines:

1. the clean retained-run pseudo-RS/SCL mode-hold firmware; and
2. the proven ACC-FIX steering-wheel cruise-button remap.

The clean pseudo-RS-only artifact remains unchanged in:

```text
work/run-takeover-pseudo-rs-final/
```

## Artifact

```text
JV6T-14C094-AD_pseudo-rs-plus-acc-fix.VBF
SHA-256: 7815a591aa97b767e301ee14e93f2c938c320a71139d623b5e946eea9dcb9a29
```

Target identity:

```text
F188/application: JV6T-14C094-AD
ECU address:      0x726
VBF type:         EXE
```

> [!IMPORTANT]
> The pseudo-RS logic represented here is equivalent to the vehicle-proven clean build, and ACC-FIX
> is the established implementation from `docs/acc-fix.md`. This newly combined binary has passed
> static, behavioral, integrity and Ghidra round-trip verification, but has not yet been identified
> as separately vehicle-tested. Keep that distinction when recording test results.

## What ACC-FIX adds

Both generic FlexCAN transmit paths already used by pseudo-RS are shared safely:

| TX path | Hook | Combined cave | Mailbox register |
|---|---:|---:|---|
| single-frame packer | `0x0FC2C2` | `0x11A400` | `r10` |
| periodic walker | `0x0FC440` | `0x117400` | `r29` |

At each hook the firmware uses one save frame, then executes:

```text
ACC-FIX for HS 0x030 mailbox only
→ pseudo-RS entry/presentation or HS 0x150 handling
→ restore registers
→ replay displaced OEM instruction(s)
→ return
```

ACC-FIX gates on mailbox CS `0xFFFC0080`, corresponding to HS-CAN `0x030`. Every other mailbox
passes through unchanged.

### RES+ remap

The newer SWM source field is `0x030 d1 bit6`. On the rising edge, a shared latch at `0x40011000`
selects one output for the whole held press:

```text
if (decoded 0x0C0 d0 & 0x48) != 0 and decoded 0x060 d6 != 0:
    emit CC_Res in 0x030 d5 bit5
else:
    emit CC_Set_Plus in 0x030 d5 bit7

clear original d1 bit6
```

The decoded input addresses are:

```text
0x40000707  decoded 0x0C0 d0
0x40000705  decoded 0x060 d6 stored set-speed
```

The decision remains latched while the button is held, preventing a Resume press from becoming Set+
when PCM cruise state changes during that same physical press. Release clears the latch so the next
press is evaluated afresh.

### LIM remap

```text
if 0x030 d1 bit5 is set:
    d6 = (d6 & 0x9F) | 0x40   # d6[6:5] = 0b10
    clear d1 bit5
```

All packed neighboring bits are preserved.

## Isolation from pseudo-RS

ACC-FIX and pseudo-RS use separate scratch regions:

```text
ACC-FIX press latch: 0x40011000
pseudo-RS state:     0x40011200..0x4001121B
```

They share only the two TX hook sites. The hooks, stack frame, registers, displaced instructions and
return paths are combined in one generated cave per TX path; no hook is patched twice.

A binary comparison against the clean pseudo-RS artifact found only three application clusters:

```text
0x117417..0x117946  periodic-walker cave changes/additions
0x11A417..0x11A568  single-frame cave changes/additions
0x13FFFE..0x13FFFF  repaired internal sum8
```

No other pseudo-RS cave, hook, direct edit, or application byte changed. VBF block CRCs and the file
CRC naturally differ because the application payload differs.

For complete pseudo-RS behavior, hooks, state transitions, exits and safety boundaries, read:

- [`../../docs/pseudo-rs-retained-run.md`](../../docs/pseudo-rs-retained-run.md)
- [`../../docs/acc-fix.md`](../../docs/acc-fix.md)

## Verification result

```text
21 pseudo-RS behavioral tests passed
9 ACC-FIX behavioral tests passed
178 firmware checks passed
12 caves/hooks plus the direct edit round-tripped as VLE
3391 OEM application bytes changed
0 unexpected OEM differences
```

Integrity:

```text
internal sum8:       0x86D1
application CRC-16: 0x318E
RCHW CRC-16:        0x52E7
file CRC-32:        0xF4882042
VBF integrity:      OK
```

The verifier additionally checks both ACC-FIX copies for:

- exact `0x030` mailbox gating;
- both decoded PCM input addresses;
- the shared edge latch;
- Resume and Set+ destination masks;
- clearing the original RES+ source bit;
- LIM destination masking and source clearing;
- exactly one balanced save frame per shared TX cave;
- displaced OEM instruction replay.

## Rebuild and verify

```bash
cd /home/gl/Projects/ford/BCM/Research
. .venv/bin/activate
python3 -O work/run-takeover-pseudo-rs-acc-fix/02_build_caves.py
python3 -O work/run-takeover-pseudo-rs-acc-fix/03_build_vbf.py
python3 work/run-takeover-pseudo-rs-acc-fix/04_verify.py
```

## Flash command

After confirming the ECU application identity is exactly `JV6T-14C094-AD`:

```bash
vbflasher flash --quiet-bus --yes /home/gl/Projects/ford/BCM/Research/work/run-takeover-pseudo-rs-acc-fix/JV6T-14C094-AD_pseudo-rs-plus-acc-fix.VBF
```
