# Upgrading to Another 1.2

## Before switching

Keep the exact Core and Gateway revisions together. Test the new checkout with the isolated doctor and a disposable workspace. Back up the database consistently with its WAL, attachments, verifier profile, signing material, worker identity state, and any private request store and seal. Keep these backups and the previous checkout outside the repository. Test recovery in isolation. Run only one writer deployment against a live workspace.

Use Python 3.11 with cryptography installed. Reinstall Gateway dependencies from the lockfile in the new checkout. Stop new admissions and allow existing requests and verification jobs to finish before switching both components. Refresh client tool catalogs after the switch.

## Changes for operators

- Human decisions use an exact evidence snapshot. Run the Core CLI command `preview-decision` with the problem, attempt and purpose (`solve` or `publish`). Inspect the returned evidence. Supply `basis_sha256` as `--basis-hash` and the same `--attempt-id` to `mark-solved` or `approve-publication`. Publication also requires `--binding-hash` from `basis.binding_hash`. Match the world-first option on both calls. If the evidence changes, preview it again.
- Next preparation accounts for time already spent on transport and reserves time for the final transaction. The database serializes expensive preparation per workspace. Keep its adjacent lock file in place. A timeout alone cannot establish whether a write committed.
- Private request copies are optional. The copy store must be provisioned separately by the operator and bound to the original location and seal. A saved copy cannot establish acceptance of a research request. Reconcile uncertain outcomes using the original worker's receipt. Never replay a request solely because a receipt is missing. Credential replacement via the shared gateway remains disabled.
- The default verifier runs locally. The optional serial verification adapter needs a separately provisioned trusted worker, a pinned host key, a signed response key, an operator policy for this database and an explicit `ANOTHER_FORMAL_HOST`. No worker installation, operator grants or private settings ship in this release. Only authorized, independent 8 GiB jobs with matching admission history qualify. The scheduled 120, 300 or 600 second budget is bound to the request. A signed resource return stays at the same stage locally. An uncertain reply stays on hold. Formal verification, semantic review and publication are separate decisions.

## Rolling back code

Stop admissions, drain both components and reconcile in-flight work. If the previous build cannot interpret a new record or hold, keep that operation paused until the operator has checked compatibility in isolation. Preserve all new evidence, private copies and unresolved requests. Switch Core and Gateway back together using the saved revisions and matching configuration. Check the catalogs, operator access, job queue and receipt history before resuming. Do not replace current research data with an older snapshot to undo a code change.
