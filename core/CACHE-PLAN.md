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

For an admitted serial 8192 job with cache advice enabled, let A be measured Windows availability in MiB. Reduce the expected warm floor when A is close to the launch threshold. Use H = max(min(3328, max(0, A - 10240 - 3072)), A - 14336). During the full scan, request max(0,T-H) MiB of cache release only after reading each selected file. For a standalone proof on its first pass, T = 8704 + min(2048, max(0, 13312 - A)). This gives a 10752 MiB target near the launch threshold and returns to 8704 MiB at 13312 MiB of free memory. Actual host and guest availability still determine admission. With trusted dependency modules or a previous admission wait on the formal queue, T is 10752 MiB. The second target includes the 10240 MiB post-hash threshold and a 512 MiB margin. Requests are bounded by the profile itself. More advice may increase future disk reads. Measure both on the deployment machine.

Monitor actual hash_ms, profile.advice_mb, profile.before/after.read_bytes, guest cache, host available memory, admission waits, and queue age together. Distinguish the first cold pass from repeat passes and compare similar request tiers. If the workload shifts, recalibrate in isolation before rollout. Restore the previous paired code for regressions, never an old research database.

The 2560 MiB pilot observed 5897 MiB of available host memory at the end of the pass. In the one-to-one advice model this gives a zero-advice intercept of 3337 MiB. Rounding this down to a 128 MiB grid gives 3328. The original nominal target for 6144+512 was 3328 MiB. The first pass now targets 8192+512, giving 5376 MiB at the same intercept. For greater free memory, the growth envelope of 14 GiB rounds up the largest calibrated starting headroom minus the intercept. This is a sizing heuristic. The kernel may retain or discard pages independently. No previous release estimate is used to decide whether verification is authorized.

After the profile passes, the serial WSL helper for tiers 8192 and larger waits for one more Windows measurement over its existing pipes. The serial WSL worker uses one reader for the entire scan on these tiers, including standalone proofs. After the scan Windows requires 10240 MiB for any 8192 MiB job, 14336 MiB for a 12288 MiB job, or 18432 MiB for a 16384 MiB job. The guest checks its own remaining budget again. A shortfall or missing measurement returns ADMISSION_WAIT before any Lean process. Initial launch gates still apply. On the serial 8192 MiB lane a shortfall of up to 512 MiB can trigger up to five seconds of resampling at the applicable gate. No runtime minimum is guaranteed.

If the parent freezes during the post-hash exchange, the one-shot helper has its own 15-second deadline. It exits with status 75 without waiting for the parent to drain the pipes. The OS releases the reservation. No Lean process starts and the failed transport cannot produce proof evidence.

## Crash containment and disk recovery

Each Linux child clears its own crash mapping mask before Landlock and checks the value before executing Lean. This limits memory written to a piped crash handler even where a zero core size limit alone is ineffective. Small dumps with kernel notes can still exist. The parent and global crash settings stay unchanged. A failed mask check yields sandbox unavailability with no verification evidence.

A severe disk stall or a WSL verifier child exit of -11 or 139 defers the next stage for at least 30 seconds. WSL exits of -9 or 137 also start this wait when the existing verifier classifies the result as MEMORY_LIMIT. Other forced exits retain their normal scheduling. The worker looks for three consecutive healthy disk samples. At 90 seconds it allows a 15-second probe window even if samples are missing. Until recovery the same 90-second hold and 15-second probe repeat. A new severe stall after recovery starts a fresh hold. All memory and profile checks still apply. The affected job keeps its original classification.

## Scheduling during memory pressure

The serial worker samples host availability again when choosing a lower tier. For example, when a 12288 MiB job is deferred, an 8192 MiB job can still be selected at 10240 MiB of measured host availability. After a post-hash deferral it prioritizes smaller jobs for up to 120 seconds. Only a host-only shortfall can lift this preference early, when measured host availability reaches the previous starting value plus the measured deficit. On the formal queue a job deferred after a full scan uses its next eligible time for ranking. Earlier admission probes retain the original submission time. This allows ready peers in the same tier to run when the pause lifts. Dependency pins, priority adjustments and the earliest eligible time still apply. Every selected job keeps its original memory limit and reservation type. The worker checks admission again before execution. A read-only poll can skip a write transaction when a lane has no ready rows. A running row always triggers the existing recovery checks.

A resource deferral delays the next eligible probe by 30 seconds for waits 1 through 3, 60 seconds for waits 4 through 8 and 120 seconds thereafter. For the serial 8192 MiB lane with cache advice enabled, every fourth consecutive wait can trigger the existing profile-only maintenance pass when small probes would keep covering the same files or the shortfall exceeds the bounded retry range. Intermediate shortfalls use the larger bounded plan first. After eight waits this lane can also use the profile pass at the same interval if the guest could not free enough pages while retaining a warm cache. The maintenance helper checks guest cache availability, acquires both slots, authenticates the manifest and enforces the shared cooldown. Its response cannot grant admission. Windows is measured again, even on success.

The existing limit of 120 waits still applies. Under persistent pressure, formal verification can end as UNVERIFIABLE and a precheck as UNAVAILABLE. Neither outcome refutes the claim. Inspect verification_queue.resource_waits for counts, maximum waits, earliest eligible probe time in UTC and the serial host floor. The next eligible time does not reserve a slot.

## Full profile reads

Serial WSL jobs of 8192 MiB and above use a single profile reader from the start of the scan, even if the last disk sample was quiet. Other serial WSL jobs retain the existing pressure signal. This caps concurrent reads and can increase latency. It cannot prevent a controller reset.

Each reader handles groups of at most 16 adjacent small files totaling at most 256 KiB per group. Larger files are handled individually. Every file is hashed again, including the final partial group. After a serial run, when cache advice is enabled and Windows reports 2048 to 3071 MiB available, the worker requests only enough local profile page release to target 3584 MiB. Critical pressure below 2048 MiB retains emergency reclamation. Check actual host measurements and profile read volume before drawing conclusions about speed.
