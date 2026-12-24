"""One-shot private operator report. Observations never authorize a retry."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import sys
from datetime import datetime, timezone, timedelta


def _events(folder, pattern, start, end, counts):
    files = 0
    for path in sorted(folder.glob(pattern)):
        if path.is_symlink() or not path.is_file():
            continue
        files += 1
        with path.open("rb") as stream:
            for raw in stream:
                try:
                    if len(raw) > 65536:
                        raise ValueError
                    row = json.loads(raw)
                    if type(row["at_ms"]) is not int or not isinstance(row["stage"], str):
                        raise ValueError
                    if start <= row["at_ms"] < end:
                        yield row
                except (ValueError, KeyError, TypeError, RecursionError):
                    counts["unreadable"] += 1
    if not files:
        counts["empty_log_sources"] += 1


def correlate(gateways, core_tx, start, end):
    """Only return counts. Suppress ambiguous call references and raw log fields."""
    if start >= end or not gateways or not all(p.is_dir() for p in [*gateways, core_tx]):
        raise ValueError("Expected an increasing interval and existing log directories")
    counts = Counter()
    unknown = set()
    sent = set()
    send_times = {}
    ops = defaultdict(set)
    samples = defaultdict(list)
    def record(field, value):
        if type(value) in (int, float) and 0 <= value <= end - start:
            samples[field].append(value)

    for folder in gateways:
        for row in _events(folder, "another-*-local.*.jsonl", start, end, counts):
            stage = row["stage"]
            if stage not in ("backend_send_started", "backend_outcome_unknown"):
                continue
            ref = row.get("call_ref")
            if not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{8}:[1-9][0-9]{0,13}", ref):
                counts["invalid_ref"] += 1
                continue
            if stage == "backend_send_started":
                if ref not in sent:
                    send_times[ref] = row.get("elapsed_ms")
                elif send_times.get(ref) != row.get("elapsed_ms"):
                    send_times.pop(ref, None)
                sent.add(ref)
            else:
                unknown.add(ref)
            tool = row.get("tool")
            if isinstance(tool, str) and tool != "other_catalogued_tool":
                ops[ref].add(tool)
    counts["send_observed"] = len(sent)
    counts["outcome_unknown"] = len(unknown)
    counts["unknown_without_send_in_window"] = len(unknown - sent)
    stages = defaultdict(set)
    identities = defaultdict(set)
    times = defaultdict(dict)
    metrics = defaultdict(list)
    for row in _events(core_tx, "dispatch-*.jsonl", start, end, counts):
        ref = row.get("call_ref")
        if not isinstance(ref, str) or ref not in unknown:
            continue
        if row["stage"] in ("dispatch_returned", "dispatch_raised", "reply_flushed",
                            "identity_bound", "dispatch_enter", "write_boundary"):
            stages[ref].add(row["stage"])
            times[ref][row["stage"]] = row["at_ms"]
            if isinstance(row.get("researcher"), str):
                identities[ref].add(row["researcher"])
            if row["stage"] == "write_boundary":
                for key in ("begin_wait_ms", "write_hold_ms"):
                    metrics[ref].append((key, row.get(key)))
            if row["stage"] == "reply_flushed":
                metrics[ref].append(("write_flush_ms", row.get("write_flush_ms")))
            if row["stage"] != "reply_flushed" and isinstance(row.get("op"), str):
                ops[ref].add(row["op"])
    by_op = Counter()
    by_end = Counter()
    for ref in unknown:
        names = ops[ref]
        seen = stages[ref]
        ambiguous = (len(names) > 1 or len(identities[ref]) > 1
                     or {"dispatch_returned", "dispatch_raised"} <= seen)
        name = next(iter(names)) if len(names) == 1 and not ambiguous else "unresolved"
        allowed = {"commit_result", "propose_claim", "next_research_problem",
                   "list_artifacts", "search_research_knowledge", "unresolved"}
        by_op[name if name in allowed else "other"] += 1
        if ambiguous:
            outcome = "ambiguous"
        elif "dispatch_raised" in seen:
            outcome = "raised"
        elif "dispatch_returned" in seen:
            outcome = "returned_and_flushed" if "reply_flushed" in seen else "returned"
        else:
            outcome = "terminal_unobserved"
        by_end[outcome] += 1
        if not ambiguous:
            record("tool_admission_to_send_ms", send_times.get(ref))
            if {"identity_bound", "dispatch_enter"} <= seen:
                record("dispatch_to_identity_ms", times[ref]["identity_bound"] - times[ref]["dispatch_enter"])
            for key, value in metrics[ref]:
                record(key, value)
    return {"observed": dict(counts), "unknown_by_operation": dict(by_op),
            "unknown_timings": {key: {"samples": len(values), "max_ms": max(values)}
                                 for key, values in samples.items()},
            "unknown_by_core_terminal": dict(by_end)}


def _utc(ms):
    return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=ms)).isoformat()


def unlinked(db, start, end):
    """Current version, same author, any artifact. No intent or receipt inferred."""
    if start >= end:
        raise ValueError("Expected an increasing interval")
    uri = db.resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=0.5)) as conn:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        rows = conn.execute("""
            SELECT c.claim_id, c.version FROM claims c
            WHERE c.created_at >= ? AND c.created_at < ?
              AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.claim_id=c.claim_id
                    AND a.claim_version=c.version AND a.actor_id=c.actor_id)
            ORDER BY c.created_at, c.claim_id""", (_utc(start), _utc(end)))
        return [{"claim_id": cid, "version": version} for cid, version in rows]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", action="append", type=Path, required=True)
    parser.add_argument("--core-tx", type=Path, required=True)
    parser.add_argument("--db", type=Path, help="Include private IDs of unlinked claims")
    parser.add_argument("--since-ms", type=int, required=True)
    parser.add_argument("--until-ms", type=int, required=True)
    args = parser.parse_args()
    report = correlate(args.gateway, args.core_tx, args.since_ms, args.until_ms)
    if args.db:
        report["unlinked_at_read"] = unlinked(args.db, args.since_ms, args.until_ms)
    report.update(since_ms=args.since_ms, until_ms=args.until_ms,
                  scope="Observed events only. Verify original receipt as the submitting worker. Never replay.")
    json.dump(report, sys.stdout, indent=2, sort_keys=True)


if __name__ == "__main__":
    main()
