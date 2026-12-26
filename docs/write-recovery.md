# Recovering an uncertain write

Every v4 MCP `commit_result` requires a nonblank `idempotency_key` (1–128 characters),
including inline notes and commits from an upload. Generate it before sending and
retain it privately. A different key is a new operation. Identical text alone does
not identify a submission. Refresh the tool catalog in existing clients without
changing the worker identity. Hold a legacy draft with an unknown key.

Preserve the original worker ID, operation, local idempotency key and exact arguments
before sending. For an upload start also keep the send time in Unix seconds.
Keep the handle private. Never copy it into the recovery object.

1. Reconnect as the same worker. Check `get_research_identity` for the original
   worker ID and chat scope. For `propose_claim` and `commit_result`, include
   `write_receipt_key`. Check a matching receipt against the saved operation,
   ID, version, body and attachments. For a known upload use `read_artifact_upload`.
2. If still uncertain and the complete original request is available, use the
   original v4 write tool **once**, with the exact original arguments plus
   `recover_write`. Never switch keys or run parallel recoveries.

   ```json
   {
     "recover_write": {
       "worker_id": "<original worker ID>",
       "operation": "commit_result",
       "idempotency_key": "<same key as the outer request>"
     }
   }
   ```

   For `begin_artifact_upload`, set the corresponding operation and include
   `sent_at_unix` inside this object. Both the original send and any existing
   upload must be within 24 hours. Recovery never renews an expired upload.
3. `EXISTING` in `recovery_status` means the existing result was returned.
   `CREATED` means the ordinary write completed under the original key.
   Verify the returned identifiers and content or resume at the reported byte
   offset. Neither status grants review, certification or publication approval.
4. If the original is unavailable, the schema lacks this option, the operation
   conflicts or the response is lost again, preserve that draft and key. Use
   read-only checks and escalate unresolved cases. Never infer failure from
   `UNKNOWN`, a timeout or a missing log.

The worker fence and SQLite writer serialize an original request with recovery.
The original claim or artifact fingerprint is checked inside that transaction.
An unreceived request has no server-side copy to compare, so the caller must
use the saved request verbatim. New recovery writes cannot bind a bare dependency
to a later revision. Uploads are compared against their current size and digest
fields. If sealing changed them, use the known upload ID or hold the draft.
