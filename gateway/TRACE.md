# Optional Windows gateway diagnostics

Both HTTP entrypoints enforce the 15-second dispatch budget from request arrival, including catalog lookup, queueing and idle backend renewal. Immediately before calling the backend, the gateway checks the local connection, SDK signal and monotonic deadline even with diagnostics off. Queue rejections are marked `queue_rejected`. Other pre-dispatch refusals are marked `not_dispatched`. A disconnect observed after dispatch cannot establish rollback. Preserve the original key and reconcile an unknown outcome before further action. This guard does not extend the SDK response timeout.

Compare a local tunnel log and one GPT trace using offset-aware times.
Run from the repository root, for example

```powershell
python -B gateway/transport_window.py tunnel.log gpt.jsonl --start 2026-01-01T12:00Z --end 2026-01-01T12:10Z
```

Counts are independent. Check rotation, coverage and drops before interpreting
a gap. A tunnel 502 can precede local admission or follow a commit. Neither
these counters nor neighboring timestamps can establish a worker's write
outcome. Use the original worker's receipt and [recovery procedure](../docs/write-recovery.md).


Configure a private local physical directory per gateway for transport tracing. Keep diagnostics outside source control. The first routed request starts the writer. Check the state and the written count after requests to each family. A successful tool response alone says nothing about log delivery.

One named pipe per lock path guards the Windows writer. After a crash a new instance can reuse a verified, marked v2 sentinel once the operating system releases the pipe. An unmarked file, an unexpected file type or an active owner blocks takeover. A later event can trigger a new attempt after 30 seconds. Inspect the failure phase, reason and possible drop count. Do not infer acceptance of a write from these counters.

For an upgrade with a legacy .writer file, stop all writers for that directory and verify that none still owns it. Preserve the old file separately before starting the upgraded gateway. If ownership is uncertain, leave the file in place. Verify both families independently after restart. Never remove a sentinel based on age alone.
