"""Read-only budget analysis. Never import into the live verifier as a gate.

All estimates are MiB. Host physical, system commit, guest available, and the
tightest finite cgroup ancestor are independent dimensions, never summed.
External markers identify a trace cohort, not attestations of system state.
"""
from __future__ import annotations

from bisect import bisect_right
import math
from typing import Any

PHASES = frozenset(("bootstrap", "build", "mount_probe", "full_hash",
                    "verity_proof", "negative_recheck", "remount", "background"))
MEMORY_KEYS = ("physical", "commit", "guest", "cgroup")
MIN_PAIRED_WINDOWS = 20  # candidate for shadow comparison, never deployment evidence
MAX_PAIR_AGE = 2.0
MAX_SAMPLE_GAP = 3.0


def _num(x: Any) -> bool:
    # bool and infinite or deliberately huge integers are not valid numbers.
    return type(x) in (int, float) and -1e18 <= x <= 1e18 and math.isfinite(x)


def _nonneg(x: Any) -> bool:
    return _num(x) and x >= 0


def _cohort(key: Any) -> bool:
    return (isinstance(key, str) and len(key) == 64
            and all(c in "0123456789abcdef" for c in key))


def _stream(rows, side, *, max_gap=None):
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{side} stream absent")
    previous = None
    identity = rows[0].get("collector") if isinstance(rows[0], dict) else None
    if not isinstance(identity, str) or not identity:
        raise ValueError("Collector identity absent")
    for idx, row in enumerate(rows):
        if (not isinstance(row, dict) or row.get("schema") != "wsl-memory-observe/v1"
            or row.get("side") != side or row.get("collector") != identity
            or type(row.get("seq")) is not int or row["seq"] != idx
            or not _nonneg(row.get("epoch")) or not _nonneg(row.get("monotonic_s"))):
            raise ValueError(f"{side} malformed or changed sample identity")
        if previous:
            wall = row["epoch"] - previous["epoch"]
            elapsed = row["monotonic_s"] - previous["monotonic_s"]
            if wall <= 0 or elapsed <= 0 or abs(wall - elapsed) > .5:
                raise ValueError(f"{side} clock discontinuity")
            if max_gap is not None and elapsed > max_gap:
                raise ValueError(f"{side} sample gap")
        previous = row
        if not _nonneg(row.get("collection_s")) or row["collection_s"] > MAX_PAIR_AGE:
            raise ValueError(f"{side} slow or incomplete collection")
    return rows


def _dimensions(host, guest):
    for row, keys in ((host, ("physical_available_mib", "commit_available_mib")),
                      (guest, ("available_mib",))):
        for key in keys:
            if not _nonneg(row.get(key)):
                raise ValueError("Memory signal unavailable: " + key)
    state = guest.get("cgroup_state")
    cg = guest.get("cgroup_available_mib")
    if state not in ("finite", "unlimited") or (state == "finite" and not _nonneg(cg)):
        raise ValueError("Guest cgroup memory hierarchy unverified")
    if state == "unlimited" and cg is not None:
        raise ValueError("Unexpected limit in unlimited cgroup")
    ancestors = guest.get("cgroup_headroom_mib")
    if (not isinstance(ancestors, dict) or len(ancestors)>32
        or any(not _cohort(k) or not _nonneg(v) for k,v in ancestors.items())
        or (state=="finite" and (not ancestors or cg!=min(ancestors.values())))
        or (state=="unlimited" and ancestors)):
        raise ValueError("Guest cgroup ancestor observations unverified")
    return dict(physical=host["physical_available_mib"], commit=host["commit_available_mib"],
                guest=guest["available_mib"], cgroup=cg)


def _near_pairs(host, guest, start, end):
    # Pair only samples at or before the anchor. Do not use a future recovery.
    h, g = ([x["epoch"] for x in rows] for rows in (host, guest))
    times = sorted({start, end, *(x for x in h if start < x < end),
                    *(x for x in g if start < x < end)})
    for t in times:
        i, j = bisect_right(h, t)-1, bisect_right(g, t)-1
        if min(i, j) < 0 or max(t-h[i], t-g[j]) > MAX_PAIR_AGE:
            raise ValueError("Missing fresh paired observations")
        yield host[i], guest[j]


def calibrate(host, guest, windows):
    """Report observed drawdowns; no promotion or automatic defaults."""
    _stream(host, "host", max_gap=MAX_SAMPLE_GAP)
    _stream(guest, "guest", max_gap=MAX_SAMPLE_GAP)
    if not isinstance(windows, list) or not windows or len(windows) > 5000:
        raise ValueError("Windows must be an explicit list")
    if not isinstance(guest[0].get("boot_id"), str) or not guest[0]["boot_id"]:
        raise ValueError("Guest boot identity unavailable")
    if any(r.get("boot_id") != guest[0]["boot_id"] for r in guest):
        raise ValueError("Guest boot changed during capture")
    groups: dict[tuple, list] = {}
    end_last = -1
    for spec in windows:
        if not isinstance(spec, dict) or set(spec) != {"start", "end", "phase", "cohort"}:
            raise ValueError("Malformed phase window")
        start, end, phase, cohort = (spec[k] for k in ("start", "end", "phase", "cohort"))
        if (not isinstance(phase, str) or phase not in PHASES or not _cohort(cohort)
            or not _nonneg(start) or not _nonneg(end) or end-start < 2 or start <= end_last):
            raise ValueError("Unknown, overlapping, unordered or too-short phase window")
        # A window must actually be covered at its end, not just have a
        # recent sample left over from an interrupted capture.
        if min(host[-1]["epoch"], guest[-1]["epoch"]) < end:
            raise ValueError("Incomplete phase tail")
        end_last = end
        paired = list(_near_pairs(host, guest, start, end))
        base_guest = paired[0][1]
        signature = base_guest.get("cgroup_fingerprint")
        if not _cohort(signature) or any(g.get("cgroup_fingerprint") != signature for _, g in paired):
            raise ValueError("Guest memory hierarchy changed or unknown")
        series = [_dimensions(*pair) for pair in paired]
        initial = series[0]
        drop = {k: max(0, initial[k]-min(point[k] for point in series))
                if initial[k] is not None else None for k in MEMORY_KEYS}
        if initial["cgroup"] is not None:
            # A different, currently non-limiting ancestor can lose more
            # memory. Apply that worst drop to the tightest live limit.
            base_limits=base_guest["cgroup_headroom_mib"]
            if any(g["cgroup_headroom_mib"].keys()!=base_limits.keys() for _,g in paired):
                raise ValueError("Finite cgroup ancestors changed")
            drop["cgroup"]=max(0,max(base_limits[k]-g["cgroup_headroom_mib"][k]
                                     for _,g in paired for k in base_limits))
        groups.setdefault((phase, cohort, base_guest["boot_id"], signature), []).append(drop)
    result = []
    for (phase, cohort, boot_id, cgroup_id), draws in groups.items():
        maxima = {k: max(d[k] for d in draws) if draws[0][k] is not None else None
                  for k in MEMORY_KEYS}
        # 25% margin is provisional telemetry output, not a safety bound.
        result.append(dict(phase=phase, cohort=cohort, boot_id=boot_id, cgroup_id=cgroup_id,
                           paired_windows=len(draws), observed_max_mib=maxima,
                           shadow_envelope_mib={k: math.ceil(x*1.25) if x is not None else None
                                                for k, x in maxima.items()},
                           status="SHADOW_ESTIMATE" if len(draws)>=MIN_PAIRED_WINDOWS else "INSUFFICIENT"))
    return {"status":"OBSERVATION_ONLY", "profiles":result}


def compare(host, guest, *, now, jobs, profiles, active_tokens=(), stop_window_s=5.0,
            host_decline_mib_s=0.0, pressure=None):
    """Compute counterfactual light-slot count; does not grant a lease.

    active_tokens reserve the *full remaining incremental envelope*; without
    attribution the caller should re-count the full reservation. An existing
    exclusive lease is not silently made shareable. Phase 1 models only 4 GiB.
    """
    def closed(reason):
        return dict(status="SHADOW_ONLY", launch_allowed=False, new_slots=0, reason=reason)
    if (pressure is not False or not _nonneg(host_decline_mib_s)
        or not _num(stop_window_s) or not 1 <= stop_window_s <= 30):
        return closed("PRESSURE_OR_INVALID_WATCHDOG_INPUT")
    if (not _nonneg(now) or any(not isinstance(r, dict) or not _nonneg(r.get("epoch"))
        or not 0 <= now-r["epoch"] <= MAX_PAIR_AGE for r in (host, guest))):
        return closed("STALE_OR_MISSING_SAMPLE")
    if any(r.get("schema")!="wsl-memory-observe/v1" or r.get("side")!=side
           or not isinstance(r.get("collector"),str) or not r["collector"]
           or not _nonneg(r.get("collection_s")) or r["collection_s"]>MAX_PAIR_AGE
           or now-r["epoch"]+r["collection_s"]/2>MAX_PAIR_AGE
           for side,r in (("host",host),("guest",guest))):
        return closed("UNTRUSTED_SAMPLE_FORMAT")
    try:
        a = _dimensions(host, guest)
    except ValueError:
        return closed("MISSING_MEMORY_DIMENSION")
    if a["physical"] < 6144:
        return closed("HOST_WARNING_NO_NEW_WORK")
    boot = guest.get("boot_id")
    group = guest.get("cgroup_fingerprint")
    if not isinstance(boot, str) or not boot or not _cohort(group):
        return closed("UNKNOWN_GUEST_GENERATION")
    host_margin = max(1536, math.ceil(host_decline_mib_s*stop_window_s*1.25))
    floor = dict(physical=4096+host_margin, commit=6144, guest=1536, cgroup=1024)
    sums = {k:0 for k in MEMORY_KEYS}
    if (not isinstance(jobs, (tuple,list)) or not isinstance(active_tokens, (tuple,list))
        or not isinstance(profiles, (tuple,list))):
        return closed("BAD_JOB_OR_RESERVATION_LIST")
    if len(active_tokens) > 2:
        return closed("BAD_TOKEN_COUNT")
    if len(active_tokens) == 2:
        return closed("NO_FREE_SLOT")
    entries = [*active_tokens, *jobs]
    added = 0
    stop = "NO_JOB"
    for i, job in enumerate(entries[:2]):
        active = i < len(active_tokens)
        if (not isinstance(job, dict) or job.get("tier") != 4096
            or type(job.get("exclusive")) is not bool):
            stop = "UNKNOWN_OR_NON_LIGHT_JOB"
            break
        if job["exclusive"]:
            stop = "EXCLUSIVE_NOT_SHAREABLE"
            break
        if job.get("phase")!="verity_proof":
            # Standalone expensive phase envelopes are observable, not
            # eligible for this light-pair shadow example. In particular,
            # do not model two negative scans as admissible.
            stop = "NOT_IN_LIGHT_PROOF_LANE"
            break
        candidates = [x for x in profiles if isinstance(x, dict) and x.get("phase") == job.get("phase")
                      and _cohort(job.get("cohort")) and x.get("cohort") == job.get("cohort")
                      and x.get("boot_id") == boot and x.get("cgroup_id") == group]
        if len(candidates)!=1 or candidates[0].get("status")!="SHADOW_ESTIMATE":
            stop = "NO_MATCHING_CALIBRATION"
            break
        profile = candidates[0]
        observed = profile.get("shadow_envelope_mib")
        if (type(profile.get("paired_windows")) is not int
            or profile["paired_windows"] < MIN_PAIRED_WINDOWS or not isinstance(observed, dict)
            or any(a[k] is not None and not _nonneg(observed.get(k)) for k in MEMORY_KEYS)):
            stop = "INVALID_OR_UNDERSAMPLED_PROFILE"
            break
        if active:
            # No per-job resident attribution is attempted in Phase 1.
            for k in MEMORY_KEYS:
                sums[k] += observed[k] if a[k] is not None else 0
            continue
        tentative = i+1
        guest_floor = 1024+tentative*(4096+512)
        host_floor = 11264 if tentative==2 else 2048
        if (a["physical"] < host_floor or a["guest"] < guest_floor
            or (a["cgroup"] is not None and a["cgroup"] < guest_floor)):
            stop = "LEGACY_FLOOR"
            break
        if any(a[k] is not None and a[k] < floor[k]+sums[k]+observed[k] for k in MEMORY_KEYS):
            stop = "DYNAMIC_BUDGET"
            break
        for k in MEMORY_KEYS:
            sums[k] += observed[k] if a[k] is not None else 0
        added += 1
        stop = "SHADOW_FITS"
    return dict(status="SHADOW_ONLY", launch_allowed=False, new_slots=added,
                reason=stop, estimated_remaining_reservations_mib=sums,
                required_reserve_mib=floor, observed_mib=a)


def historical_host_summary(rows):
    """Summarize a host-only trace; notably cannot calibrate guest or a phase."""
    if not isinstance(rows, list) or len(rows) < 2:
        raise ValueError("Need two host rows")
    numbers = []
    for row in rows:
        t, h = row["epoch"], row["host_available_mib"] if "host_available_mib" in row else row["physical_available_mib"]
        if (not _nonneg(t) or not _nonneg(h) or (numbers and t <= numbers[-1][0])):
            raise ValueError("Invalid host trace order or data")
        numbers.append((t,h))
    t0, h0 = numbers[0]
    tm, hm = min(numbers,key=lambda item:item[1])
    return dict(status="HOST_ONLY_NOT_CALIBRATION",samples=len(numbers),start_mib=h0,
                minimum_mib=hm,minimum_after_s=round(tm-t0,3),
                duration_s=round(numbers[-1][0]-t0,3),
                max_sample_gap_s=round(max(b[0]-a[0] for a,b in zip(numbers,numbers[1:])),3),
                max_sample_decline_mib_per_s=round(max(0,max((a[1]-b[1])/(b[0]-a[0])
                                                         for a,b in zip(numbers,numbers[1:]))),3))
