# Optional Windows gateway diagnostics

Configure a private local physical directory per gateway for transport tracing. Keep diagnostics outside source control. The first routed request starts the writer. Check the state and the written count after requests to each family. A successful tool response alone says nothing about log delivery.

One named pipe per lock path guards the Windows writer. After a crash a new instance can reuse a verified, marked v2 sentinel once the operating system releases the pipe. An unmarked file, an unexpected file type or an active owner blocks takeover. A later event can trigger a new attempt after 30 seconds. Inspect the failure phase, reason and possible drop count. Do not infer acceptance of a write from these counters.

For an upgrade with a legacy .writer file, stop all writers for that directory and verify that none still owns it. Preserve the old file separately before starting the upgraded gateway. If ownership is uncertain, leave the file in place. Verify both families independently after restart. Never remove a sentinel based on age alone.
