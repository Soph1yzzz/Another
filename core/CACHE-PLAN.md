# Serial Lean cache planning

This is a performance policy for the single-worker Windows deployment. It grants no memory, reservation, trust or certification. Keep admission, resource limits, kernel isolation, trusted manifest verification, SHA-256 for every regular file and the checker intact. There is no reuse of verification results. The existing Windows and Linux gates always apply. No system-wide cache changes.

## Objective and limits

For a given target D pages and authenticated file sizes, minimize nominal pages advised and then number of files touched, subject to requesting at least D pages, or all available pages if the target exceeds total capacity. For nonzero file sizes b_i and page size p the capacity is ceil(b_i / p). Request from the largest capacities in descending order, clipping the last request to the exact page boundary. This is optimal for the stated objective. No solution using k files can cover more pages than the k largest combined, and the construction stops at the first feasible k. Equal capacities follow manifest order to make the selected prefix repeatable.

The objective is a proxy. The OS can ignore hints, evict other pages, terminate an idle guest or delay returning memory to the host. File coverage is not physical residency. Per-file reload costs, future demand and competing memory are not known, so no claim of globally optimal latency is made.

## Local calibration

All sizes below are MiB. The existing Windows threshold for a serial 8192 job is 6144. A 512 margin covers the measured 99th percentile of short downward swings in the 3072 to 6143 range on December 20. It is a tuning choice, never an admission credit.

- When availability A is between 3072 and 6143, first advise the deficit to 6656. Re-read the Windows counter. If admission still fails, return the original admission wait. Under continuing pressure the next eligible probe retains legacy full advice. Both cooldowns and the maintenance reservation apply.
- For an admitted serial 8192 job with cache advice enabled, estimate the warm floor H = max(3328, A - 14336) using the observed full-pass growth and warm floor of this machine. During the full scan, advise max(0,6656-H) MiB only after reading each selected file. This caps steady advice at 3328 MiB. The floor is an empirical estimate in a bounded controller, not an assertion of available memory. The same pages are selected on successive passes rather than cycling through the profile.
- Unavailable memory measurements never become grants. Critical pressure below 3072 and the other memory tiers retain their previous policy. The normal post-run emergency release still applies. No change to the parallel configuration, WSL settings, service environment or trust profile.

Monitor actual hash_ms, profile.advice_mb, profile.before/after.read_bytes, guest cache, host available memory, admission waits, and queue age together. Distinguish the first cold pass from repeat passes and compare similar request tiers. If the workload shifts, recalibrate in isolation before rollout. Restore the previous paired code for regressions, never an old research database.

The 2560 MiB pilot observed 5897 MiB of available host memory at the end of the pass. In the one-to-one advice model this gives a zero-advice intercept of 3337 MiB. Rounding this down to a 128 MiB grid gives 3328. The nominal target for 6144+512 is then 3328 MiB. For greater free memory, the growth envelope of 14 GiB rounds up the largest calibrated starting headroom minus the intercept. This is a sizing heuristic. The kernel may retain or discard pages independently. No previous release estimate is used to decide whether verification is authorized.

If the shortfall is at most 512 MiB for a serial 8 GiB verifier, sample Windows every 250 ms, up to 20 times, before starting maintenance. Stop immediately on admission, missing values or larger pressure. This optional delay occupies the serial worker but holds no DB writer or WSL reservation. It trades at most five seconds of scheduled sleeps against an otherwise possible 30-second deferral. Never treat the elapsed wait as admission.
