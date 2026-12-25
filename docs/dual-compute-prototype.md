# Dual-host Lean diagnostic release candidate

Activation requires separate owner approval. No new MCP action,
listener, Windows account or scheduled task. The existing Windows logon task
owns the pool. Both stdio transports observe successful authenticated calls
and share one protected local dispatch ledger per hub. The isolated attach
context is a test harness only.

## Scope and scheduling

A fresh inline lean_proof commit from an allowed actor, its receipt, and
the digest of the exact bytes must agree. Grants expire after 90 seconds.
An upload reference, a database flag, a standalone precheck or an old row
cannot authorize a transfer. Drafts with signed dependencies or unsupported
inputs stay on the existing path. Already queued prechecks and verification
requests for that artifact take priority. Explicit prechecks retain their
own contract. A compile hint cannot satisfy them or formal verification.

Only the original actor can read a matching compile_hint via read_artifact
or read_lean_precheck for up to ten minutes. Hints cannot establish target
type, axioms, dependencies, alignment, novelty, certification or publication.
Formal verification, full hashes, signatures and authoritative evidence stay
on Windows. The node has no database or signing interface.

A single task starts WSL on eligible demand in the background. The Mac can
start while Windows checks its pinned environment. On subsequent batches
a warm available Windows slot can take one draft without probing the Mac.
Multiple candidates use available capacity on both hosts. Admission checks
include memory, CPU, WSL reservations, host cooling and exclusive requests.
The final outstanding draft may wait briefly for a faster local slot based on observed successful service times. If it overruns the estimate, the remote can compete again. WSL retains a bounded share of profile pages only when both hosts of the VM (Windows and Linux) have headroom. This does not cache any hash decision. A 20-second admission window bounds new starts. Submitted work drains under
its own watchdogs. Priority cannot preempt an already running calculation.
Small finite examples use direct enumeration and are outside the release.

The ledger records opaque delivery IDs and outstanding status. Short-lived
hint rows contain actor and artifact IDs, digest, deadlines and diagnostic
status, never source, prompts or handles. Expired rows are removed on the
next valid commit or owner restart. Aggregate totals by host and outcome
are observational only. A lost hint cannot invalidate a successful commit.
The MCP write does not wait on a locked ledger. Grants do not cross restart.
The owner and transports share the existing trusted Windows identity.

## Operator cutover after GO

1. Verify researcher stop, drain existing work, preserve the current signed
   state and rollback package, and compare the live binaries to the reviewed
   baseline. Deploy matching precheck workers, stdio processes and the
   protected logon runtime together. Keep public-only operation available.
2. Use a separate restricted SSH key on the operator account. Pin the host,
   dedicated profile and source address. Install the reviewed compute-only
   forced command without forwarding, interactive shell or PTY. Never reuse
   or broaden the permanent public key or the expired replay key. Verify
   the forced command and permissions before allowing private requests.
3. On Ubuntu use the existing isolated unit, permit and cooling policy.
   Root owns the separate per-boot scripts and ssd-policy.json. Its fields
   are boot, nonce, expires and scope set to inline, with no approved list.
   The node authenticates the restricted Windows sender. Verify Apport off,
   no kernel pipe, zero core limits, boot and anonymous SSD support. Source
   is temporary and unlinked. No physical media erasure guarantee.
4. In DispatchLog.operator_dir(db_path), protected for the operator, provide
   a separate ssh_config and policy.json with the allowed actors, public
   set to an empty list and private_boot set to this boot. Confirm it uses
   a different private key from the public profile. The final opt-in file
   inline.json contains pin (SHA-256 of ssh_config bytes) and hello (boot,
   pilot equal to the nonce, until equal to expiry or the explicit string "persistent", scope equal to inline).
   Check the authenticated hello before any digest. Recheck authorization
   before the body. The public profile refuses private headers.
5. With the operator-controlled rollout, qualify the live scoped endpoint
   with a non-sensitive canary before opening it to research. Verify no
   duplicate send, owner-only readback and intact existing local paths.
   The persistent inline key has no calendar expiry. Mac reboot still requires thermal requalification. Timed trial keys retain their expiry. Keep public/local
   operation if qualification fails. No claim of fully unattended renewal.

## Stop and rollback

Withdraw inline.json, drain the login worker, confirm WSL and Mac are idle,
then revoke only the dedicated entry and return to the prior runtime and
task. Preserve the operator ledger. If a delivery is uncertain, stop the
dispatcher and run dual_recovery.recover with the ledger directory, original
pinned public profile and same distro. It requires the owner lock, WSL idle,
drain interval and confirmed remote idle. Never release a hold by deleting
the ledger, waiting for expiry or replaying the source. An unresolved hold
can delay the matching precheck. Resolve before switching to older binaries
that do not read the ledger. Formal verification does not consume hints.
