# Verification

The chat service stores research without a local Lean installation. Formal verification is a separate operator task. Keep the verifier serial. Do not grant researchers a terminal, key access, database access or permission to change the trusted environment.

## Host pressure

Serial WSL verification samples Windows memory again after hashing. The 8 GiB
lane requires 8 GiB available, or 10 GiB with imported modules. Larger lanes
retain their full budget plus 2 GiB. Insufficient headroom defers the job.
Under severe disk pressure the scheduler pauses new launches for 30 seconds
and leaves a probe window. It never terminates the current Lean process.

For a fully attested dependency set, a private temporary directory on Linux
tmpfs can hold up to 256 MiB of independent copies. Each copy is hashed and
compared with its signed manifest. Partial trees are discarded. On a miss,
the regular isolated disk path verifies or rebuilds the modules. Neither the
shared cache nor the scratch parent is exposed to a proof. The local attempt
log records `dependency_tmpfs=true` only when the private copy succeeded.
This diagnostic contains no paths or proof content and cannot authorize a run.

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

## Dependency preflight

Use `get_research_identity` with `check_dependencies` before proposing a long chain. There is no separate 96-level cutoff. The whole graph must fit within 4,096 nodes including the candidate and 32,768 edges. The reported maximum depth follows from the node limit. Individual operations also have work budgets. Exhaustion never counts as a successful check.

`STALE_PINS` reports historical references and up to 16 parent edges. Review the affected sources and obtain fresh reviews for changed bindings. Preflight never rewrites references, reserves revisions or certifies a claim. A successful read only covers the submitted dependencies at that instant.

### Planning revisions before formal submission

When dependencies are stale, read `dependency_check.repair_plan` during preflight or `repair_plan` on `get_lane_target` and `get_finalization_target`. A plan is advisory. It stays outside the reviewed target and its hash. A matching target hash does not establish that the plan is still current.

1. Start with layer 1. Compare the pinned and current revisions, proof texts, assumptions and scope. Coordinate with the authors. A current revision can still be unsuitable. Stop on any unresolved conflict.
2. Review all direct dependencies. Each step shows up to four examples each for `compare` and `waits_for`, with total counts. A null source is a proposal. For an existing artifact use `get_lane_target` with `repair_offset` set to `next_offset` for the next 16 items. Restart from zero after any change.
3. Use the normal revision and artifact workflow for approved changes, checking the expected version. Never overwrite original evidence. Recheck from the root after each change. An obsolete revision may be replaced by a different graph, so its hidden descendants are excluded unless another unchanged route reaches them.
4. Obtain fresh independent reviews for revised bindings. Recheck the entire source before formal submission. Absence of a plan alone grants no approval.
