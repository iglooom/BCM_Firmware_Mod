# Final pseudo-RS retained-run build

This directory contains the clean `JV6T-14C094-AD` retained-run firmware and its reproducible build
and verification pipeline.

Read the full implementation document:

- [`../../docs/pseudo-rs-retained-run.md`](../../docs/pseudo-rs-retained-run.md)

Final artifact:

```text
JV6T-14C094-AD_takeover-pseudo-rs-final.VBF
SHA-256 9faab519b6a90c4fdc051c811a453a31639b85f11236f71fd3917af9dcc24887
```

Rebuild and verify from the repository root:

```bash
. .venv/bin/activate
python3 -O work/run-takeover-pseudo-rs-final/02_build_caves.py
python3 -O work/run-takeover-pseudo-rs-final/03_build_vbf.py
python3 work/run-takeover-pseudo-rs-final/04_verify.py
```

The final image contains no temporary `0x295` diagnostic telemetry.
