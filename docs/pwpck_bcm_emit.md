# pwpck_bcm_emit.md — BCM emits `ImmoControlCmd_T1` to drive PCM `PwPck_D_Stat` 5↔8

**Audience:** an engineer flashing this BCM to make the vehicle *report* "remote started"
(`PwPck_D_Stat = 8`) while the engine runs on a normal key start, in cooperation with the
patched PCM.

**Companion (PCM side):** `PCM/PCM_Research/how-to-change-modes.md` (wire contract) and
`PCM/PCM_Research/PWPCK_STATE_CHAIN.md` §9 (the patched PCM edge — read it, the edge model
below depends on it). **Read `BCM/Research/AGENTS.md` first** — every rule there applies.

**Image:** `JV6T-14C094-AD` merged app (`work/flash_merged.bin`, mem addr == file offset,
SRAM `0x40000000`). Ghidra baseline `ghidra_proj/BCM_C1MCA`; annotated mod program
`ghidra_proj_pwpck/BCM_pwpck`. **All addresses below are version-specific — re-derive on
any other BCM image.**

---

## 0. One-paragraph summary

The BCM builds HS-CAN `0x150` (`BCM_h_FrP02`). Byte 2 low-3 is `ImmoControlCmd_T1`
(`ImmoControlCmdCoding`: 0 IDLE, 1 MOTIVE_START_RQST, 2 NONMOTIVE_START_RQST, …). On a stock
key start the BCM emits **IDLE only** (proven: 2782/2782 frames, §1). To report remote-started
we make the BCM **emit** the command on demand: a persistent arm byte selects `NONMOTIVE (2)`
→ patched-PCM `PwPck = 8`, or `MOTIVE (1)` → `PwPck = 5`. The write is done at the FlexCAN TX
mailbox (same technique as `acc-fix`/`rke-lock`), read-modify-write of the low 3 bits only.

---

## 1. Why this is an *emit*, not a remap (key evidence)

`work/rs-trigger/391_final_evidence.py`, section (b) — `0x150` d2 low-3 distribution across
whole captures:

| capture | distribution |
|---|---|
| **KEYRUN** (normal start, engine running — the control) | **`0`(IDLE) × 2782 / 2782** |
| remote-start run 1 | `0` × 872, `2`(NONMOTIVE) × 256 |
| remote-start run 2 | `0` × 615, `2` × 163, `6`(SHUTDOWN) × 2 |
| remote-start run 3 | `0` × 3067, `2` × 1141, `1`(MOTIVE) × 7 |

During plain key running the BCM never sends MOTIVE or NONMOTIVE — there is no existing frame
to "remap" (unlike acc-fix). The BCM must be made to actively drive the command field.

---

## 2. The corrected PCM edge model (from `PWPCK_STATE_CHAIN.md` §9)

The patched PCM (v2) is **not** level-triggered. Its hooks write `d0014934` (and `d0007D3A`
for `0x0C0`) and **latch the value in RAM**:

- **One short NONMOTIVE(2) burst → `PwPck` 8, and it stays 8 through any amount of IDLE.**
- **One short MOTIVE(1) burst → back to 5.**
- IDLE (`d1==0`) cannot revert it — PCM hook A takes the OEM branch and hook B is not reached.
  Only `d1==1` reverts.
- Asymmetric: at PwPck 5 the PCM's hook A is live (5→8); once at 8 the PATS machine sits in
  state 3 so hook B is live (8→5).
- **Minimum burst length is UNRESOLVED** on the PCM side (PATS task period unknown). Rule:
  **send a contiguous burst of ~7–8 frames (~140 ms)** — empirically caught (OEM MOTIVE burst →
  response in 134 ms). Do not rely on a single isolated frame. Repeating/keepalive is idempotent.

**BCM consequence:** the cave forces the command value *while the arm byte is set*. Holding the
arm ≥ ~200 ms naturally emits the ≥8-frame contiguous burst the PCM needs. Setting arm back to
0 stops forcing (BCM returns to its native IDLE) but does **not** by itself revert PwPck — send
`arm = 1` (MOTIVE) to return the PCM to 5.

Requires the **patched PCM v2** (`DV4A-14C204-SB.pwpck-nonmotive` v2, keeps `0x280` and `0x0C0`
consistent). With a stock PCM there is no 5→8 edge and this BCM mod does nothing.

---

## 3. The `0x150` TX path (re-derived in this image)

`work/pwpck-bcm/00_mb_index.py` (FlexCAN acceptance-filter/mailbox list):

```
HS-CAN 0x150 = TX, mailbox index 2
  MB_CS = 0xFFFC0000 + 0x80 + 2*0x10 = 0xFFFC00A0
  d0 at CS+0x08 = 0xFFFC00A8 ;  d2 at CS+0x0A = 0xFFFC00AA
```

`ImmoControlCmd_T1` = `0x150` **byte 2, bits 2..0** (`CAN-HS.dbc`: `18|3@0+`, `VAL_TABLE_
ImmoControlCmdCoding`). Byte 2 upper bits carry other signals — **RMW low-3 only**.

Composer path (reference, owner image `cflash.bin`): source frame image `0x40007BFE[+10]` →
`FUN_0004884c @0x04886C` → `DAT_40002EFC` → `FUN_0004dd96` `VOL_sig_set8(&PTR_DAT_00141238,…)`.
We do **not** hook the composer; we edit the assembled mailbox, which guarantees the value lands
regardless of composer state.

---

## 4. The mod — two TX-packer hooks + two caves + one arm byte

Reuses the exact generic FlexCAN TX packer hooks and caves proven on the bench by `acc-fix`
/`rke-lock`. **The pwpck and acc-fix mods share the same caves and arm byte and are therefore
mutually exclusive** — this image is OEM + pwpck only.

| item | value | OEM bytes (guarded) |
|---|---|---|
| HOOK1 `flexcan_tx_packer` | `0xFC2C2` → `e_b 0x117100`, ret `0xFC2C6`, mbreg **r10** | `5C EA 00 00` (`e_sth r7,0x0(r10)`) |
| HOOK2 `flexcan_tx_packer2` | `0xFC440` → `e_b 0x117300`, ret `0xFC444`, mbreg **r29** | `00 E7 B0 7D` (`se_extzh r7` + `se_sth r7,0x0(r29)`) |
| CAVE1 | `0x117100` (132 B, was `0xFF`) | — |
| CAVE2 | `0x117300` (132 B, was `0xFF`) | — |
| arm byte `L` | `0x40011000` (proven-unused SRAM; shared with acc-fix latch) | — |

Cave logic (both caves identical except mbreg / displaced tail):

```
if mbreg == 0xFFFC00A0:            # only the 0x150 mailbox
    L = *(u8*)0x40011000
    if L == 2:  d2 = (d2 & 0xF8) | 2   # NONMOTIVE -> PCM PwPck 8
    elif L == 1: d2 = (d2 & 0xF8) | 1  # MOTIVE    -> PCM PwPck 5
    # else: leave d2 untouched (pass through BCM's native IDLE)
# replay displaced OEM store(s); return
```

Registers r0/r3/r4 are saved/restored on the stack; `cr0` is clobbered by the compares but the
return targets (`0xFC2C6`/`0xFC444`) are `e_lwz`, not `cr0`-dependent branches, so this is safe.
Round-trip disassembly of both caves from the rebuilt image matches intent
(`work/pwpck-bcm/05_verify.py`).

---

## 5. Build & verify

```bash
cd BCM/Research && . .venv/bin/activate
python3 work/pwpck-bcm/00_mb_index.py        # re-derive the 0x150 mailbox index
python3 work/pwpck-bcm/01_packer_disasm.py   # confirm hook sites + displaced bytes
python3 work/pwpck-bcm/02_baseline_check.py  # confirm flash_merged.bin is OEM
python3 work/pwpck-bcm/03_build_caves.py     # assemble + round-trip caves -> patch_blobs.json
python3 work/pwpck-bcm/04_build_vbf.py       # patch APP VBF, repair sum8 + CRC16 + CRC32
python3 work/pwpck-bcm/05_verify.py          # ALL checks must pass (exit 0)
python3 work/pwpck-bcm/06_annotate_ghidra.py # annotate dedicated ghidra_proj_pwpck
python3 work/pwpck-bcm/07_verify_annotations.py
```

Verifier (`05_verify.py`) result — **ALL PASS**:

- block CRC16 (both), file CRC32, internal sum8 — OK
- behaviour sim: `L=0/3/4/5`→IDLE (unchanged), `L=1`→cmd 1, `L=2`→cmd 2; negative control and
  RMW-mask (d2 bits 3..7 preserved) — OK
- displaced replay: cave1 tail `5C EA 00 00`, cave2 tail `00 E7 B0 7D` — OK
- hooks re-disassemble from the rebuilt image to `e_b 0x117100` / `e_b 0x117300` — OK
- **OEM diff = 6 clusters / 282 B, all accounted for:** header `file_checksum`; HOOK1 `0xFC2C2`;
  HOOK2 `0xFC440`; CAVE1 `0x117100`; CAVE2 `0x117300`; sum8+adjacent block-CRC16 at `0x13FFFE`.

### Artifacts

```
VBF : work/pwpck-bcm/JV6T-14C094-AD_pwpck-bcm.VBF
      sha256 fade25f582dafdef54e9926b938bc50a1cbe0678bde2b21f1a8b38b632e4f672
      file_crc32 0x12ADFFC1 ; internal sum8 0xBE0E
flat: work/pwpck-bcm/flash_merged.pwpck.bin  (for the annotated Ghidra program)
```

---

## 6. Bench test (arm via poke) and vehicle validation

Trigger for bring-up is a **poke of the arm byte** `0x40011000` (per the operator's request):

| step | poke | expect `0x280` `PwPck_D_Stat` (d4 & 0xF) | `0x0C0` `ImmoTarget1Status` (byte1 b7..5) |
|---|---|---|---|
| baseline | (arm = 0) | 5 | 1 = EN_MOTIVE |
| **report remote-started** | `arm = 2` | **8** | **2 = EN_NONMOTIVE** (v2) |
| return to running | `arm = 1` | 5 | 1 = EN_MOTIVE |
| **negative control** | `arm = 3` / 4 / 5 | must **not** move | must not move |

Capture and decode together (from `how-to-change-modes.md` §5):

```python
cmd    = d150[2] & 0x07          # 0x150 ImmoControlCmd_T1 (BCM output)
status = (d0C0[1] >> 5) & 0x07   # 0x0C0 ImmoTarget1Status (PCM echo)
pwpck  =  d280[4] & 0x0F         # 0x280 PwPck_D_Stat (PCM result)
```

- Confirm the BCM emits `cmd = 2` on `0x150` while `arm = 2` (candump), and only then.
- Hold `arm = 2` for a **soak ≥ 1 min** — the PCM re-validates PwPck on a ~5 s timer; the engine
  must keep running (this is what catches a broken PCM patch; PCM hook B is what prevents the
  ~5 s death).
- Expected 5→8 / 8→5 latency ≈ 134 ms (OEM figure). Much slower ⇒ a different path.

---

## 7. Constraints & risks (carry-over)

- **Flash the full VBF.** The AppSW subset package crashed the ECU on the PCM side; the BCM VBF
  here is a full APP/EXE block by construction. Handle UDS `7F 31 78` as responsePending; wait
  for the final positive response (aborting after erase can brick the module).
- **Do not permanently suppress MOTIVE** — `arm = 1` (MOTIVE) is the clean 8→5 route.
- **`SHUTDOWN (6)` is not the mode switch** (it trails ignition-drop by 40–50 ms).
- **The remote-start timer still cuts ignition** (`RemoteStrt_T_Actl` on `0x290`); reporting 8
  does not by itself keep an engine running past that timer. This mod changes *reporting*, not
  the physical remote-start sequence (which is separately mapped in `docs/remote_start.md` /
  `vehicle_session_1.md` §15 and is not the goal here).
- **Reporting 8 while actually driving is outside any OEM-validated state.** Consumers that trust
  `PwPck_D_Stat == 8` as "nobody in the driver's seat" are now trusting an unauthenticated
  3-bit field on `0x150` (no PATS challenge). Enumerate those consumers before deploying, and
  audit TCM/ABS reactions to `0x280` in that condition (open on the PCM side too).
- **Not yet run on an ECU.** Static + round-trip validity ≠ on-target behaviour. Validate frame
  behaviour with `candump` on the bench/vehicle before trusting it.

---

## 8. Definition of done — status

- [x] `0x150` mailbox index (2), `MB_CS 0xFFFC00A0`, d2 at `+0x0A` re-derived from this image.
- [x] Hook sites + displaced OEM bytes re-derived and guarded.
- [x] Caves round-trip; displaced instructions replayed exactly.
- [x] Internal sum8 + both block CRC16 + file CRC32 pass.
- [x] Behaviour sim incl. negative control and RMW-mask preservation.
- [x] OEM diff limited to hooks, caves and integrity fields (6 clusters, all explained).
- [x] Ghidra annotations persist after reopening `ghidra_proj_pwpck` read-only.
- [ ] BCM boots without safe-mode/integrity fault (on-target).
- [ ] Bench: poke `arm=2/1`, confirm `0x150` cmd, `0x0C0` status, `0x280` PwPck, negative
      control, and ≥1 min soak.
