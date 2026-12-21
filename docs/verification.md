# Verification

The chat service stores research without a local Lean installation. Formal verification is a separate operator task. Keep the verifier serial. Do not grant researchers a terminal, key access, database access or permission to change the trusted environment.

## Reference environment

The integration check used Ubuntu under WSL2, Lean 4.36.0 and mathlib pinned by `core/src/math_hub/trusted_profile.py`. The verifier checks the full manifest in `trusted_environment.json` before running the candidate and independent checker in separate restricted processes.

The toolchain lives under `~/.elan/toolchains/leanprover--lean4---v4.36.0` and mathlib under `~/another-v3-trusted/mathlib4` in the Ubuntu distribution. The profile lists the exact dependency revisions and required build outputs. A matching version string alone is insufficient. This repository does not install the trusted image. If verification fails, investigate the environment. Do not regenerate the pins just to pass a check.

## Test without production keys

Use a disposable checkout on a machine with the pinned verifier environment. Run from the root with a dedicated Python environment.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install cryptography pytest
$env:PYTHONPATH = (Resolve-Path .\core\src).Path
.\.venv\Scripts\python.exe -m pytest -q core/tests/test_finalization.py::test_real_finalization_chain
```

The test provisions an isolated signing key. Production signing keys are never shipped. Key provisioning and authentication must remain under operator control. See `core/scripts/provision_verifier_key.py` and `core/src/math_hub/verifier.py`. Do not provision keys on an untrusted host.

## What a result means

Lean checks the formal target. Alignment review checks that the target expresses the intended claim. Changes to pinned dependencies can invalidate prior evidence. Novelty assessment and publication approval require separate decisions.
