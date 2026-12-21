# Serial Lean cache planning

This is a performance policy for the single-worker Windows deployment. It grants no memory, reservation, trust or certification. Keep admission, resource limits, kernel isolation, trusted manifest verification, SHA-256 for every regular file and the checker intact. There is no reuse of verification results. The existing Windows and Linux gates always apply. No system-wide cache changes.

## Objective and limits

For a given target D pages and authenticated file sizes, minimize nominal pages advised and then number of files touched, subject to requesting at least D pages, or all available pages if the target exceeds total capacity. For nonzero file sizes b_i and page size p the capacity is ceil(b_i / p). Request from the largest capacities in descending order, clipping the last request to the exact page boundary. This is optimal for the stated objective. No solution using k files can cover more pages than the k largest combined, and the construction stops at the first feasible k. Equal capacities follow manifest order to make the selected prefix repeatable.

The objective is a proxy. The OS can ignore hints, evict other pages, terminate an idle guest or delay returning memory to the host. File coverage is not physical residency. Per-file reload costs, future demand and competing memory are not known, so no claim of globally optimal latency is made.

## Serial Windows admission

All sizes here are MiB. These are minimum **measured host availability** values at launch. Guest admission, exclusive reservations and existing hard limits still apply.

| Job size | Minimum host availability |
| --- | ---: |
| 4096 | 2048 |
| 8192 | 10240 |
| 12288 | 18944 |
| 16384 (exclusive) | 23040 |

The large lanes reserve 2048 for Windows on top of the job size. The two largest also reserve 4608 for cold reads. These margins are conservative tuning choices. They cannot guarantee a runtime minimum or predict what other applications will allocate. A host that cannot meet a threshold can defer a job repeatedly. Monitor admission waits and queue age by tier.

With cache advice enabled, a serial job of 8192 or larger that falls short by up to 2816 can request its shortfall plus 512. The controller samples Windows again before launch. Larger deficits and missing measurements defer the job without a speculative cache flush. The cooldown and maintenance reservation apply. Post-run emergency advice remains available under measured pressure.

## Steady-state advice

For an admitted serial 8192 job with cache advice enabled, estimate the warm floor H = max(3328, A - 14336) using the observed full-pass growth and warm floor of this machine. During the full scan, advise max(0,6656-H) MiB only after reading each selected file. This caps steady advice at 3328 MiB. The floor is an empirical estimate. Successive passes select the same pages.

Monitor actual hash_ms, profile.advice_mb, profile.before/after.read_bytes, guest cache, host available memory, admission waits, and queue age together. Distinguish the first cold pass from repeat passes and compare similar request tiers. If the workload shifts, recalibrate in isolation before rollout. Restore the previous paired code for regressions, never an old research database.

The 2560 MiB pilot observed 5897 MiB of available host memory at the end of the pass. In the one-to-one advice model this gives a zero-advice intercept of 3337 MiB. Rounding this down to a 128 MiB grid gives 3328. The nominal target for 6144+512 is then 3328 MiB. For greater free memory, the growth envelope of 14 GiB rounds up the largest calibrated starting headroom minus the intercept. This is a sizing heuristic. The kernel may retain or discard pages independently. No previous release estimate is used to decide whether verification is authorized.

A short sampling delay near the original 6144 baseline can still occur before the stricter host gate. The 6656 target above only sizes steady-state advice. It never authorizes a launch.

## Scheduling during memory pressure

The serial worker samples host availability again when choosing a lower tier. For example, when a 12288 MiB job is deferred, an 8192 MiB job can still be selected at 10240 MiB of measured host availability. Every selected job keeps its original memory limit and reservation type. The worker checks admission again before execution. A read-only poll can skip a write transaction when a lane has no ready rows. A running row always triggers the existing recovery checks.

A resource deferral delays the next eligible probe by 30 seconds for waits 1 through 3, 60 seconds for waits 4 through 8 and 120 seconds thereafter. The existing limit of 120 waits still applies. Under persistent pressure, formal verification can end as UNVERIFIABLE and a precheck as UNAVAILABLE. Neither outcome refutes the claim. Inspect verification_queue.resource_waits for counts, maximum waits, earliest eligible probe time in UTC and the serial host floor. The next eligible time does not reserve a slot.

## Full profile reads

Each reader handles groups of at most 16 adjacent small files totaling at most 256 KiB per group. Larger files are handled individually. Every file is hashed again, including the final partial group. After a serial run, when cache advice is enabled and Windows reports 2048 to 3071 MiB available, the worker requests only enough local profile page release to target 3584 MiB. Critical pressure below 2048 MiB retains emergency reclamation. Check actual host measurements and profile read volume before drawing conclusions about speed.
