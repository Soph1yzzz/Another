"""Summarize local transport evidence without emitting payloads or identifiers.

Use epoch milliseconds for the observation window. A tunnel event cannot
identify a tool absent from the gateway. Never use this report as a receipt.
"""
from collections import Counter
from datetime import datetime
from pathlib import Path
import argparse
import json
import re
import time


def tunnel_errors(lines, start, end):
    totals = Counter()
    for raw in lines:
        if b"status_code=502" not in raw or len(raw) > 65536:
            continue
        fields = dict(re.findall(rb"(?:^| )([a-z_]+)=([^ \r\n]+)", raw))
        if fields.get(b"status_code") != b"502":
            continue
        try:
            stamp = datetime.fromisoformat(fields[b"time"].decode("ascii"))
            if stamp.tzinfo is None or not start <= stamp.timestamp()*1000 < end:
                continue
        except (ValueError, KeyError, OSError, OverflowError):
            continue
        totals["http_502"] += 1
        if fields.get(b"rpc_method") == b"tools/call":
            totals["tools_call_502"] += 1
            if (fields.get(b"failure_source") == b"client_internal" and
                    fields.get(b"upstream_response_received") == b"false"):
                totals["tools_call_client_internal_no_reply"] += 1
    return dict(totals)


def gateway_events(folder, start, end):
    stages = {"tool_admitted", "backend_reply", "backend_tool_error",
              "backend_sdk_rejected", "backend_outcome_unknown",
              "backend_not_dispatched", "backend_queue_rejected",
              "retire_started", "retire_finished", "search_budget_exceeded",
              "http_closed_early", "gateway_error"}
    totals = Counter()
    for path in folder.glob("*.jsonl"):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as stream:
            for raw in stream:
                try:
                    if len(raw) > 65536:
                        raise ValueError()
                    row = json.loads(raw)
                    if start <= row["at_ms"] < end and row["stage"] in stages:
                        totals[row["stage"]] += 1
                except (KeyError, TypeError, ValueError):
                    totals["unreadable_rows_in_files"] += 1
    return dict(totals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tunnel", type=Path, required=True)
    parser.add_argument("--correlation", type=Path, required=True)
    parser.add_argument("--since-ms", type=int, required=True)
    parser.add_argument("--until-ms", type=int, default=time.time_ns()//1000000)
    args = parser.parse_args()
    if args.since_ms >= args.until_ms or not args.correlation.is_dir():
        parser.error("Expected a valid time interval and correlation directory")
    with args.tunnel.open("rb") as stream:
        print(json.dumps({
            "since_ms": args.since_ms, "until_ms": args.until_ms,
            "tunnel": tunnel_errors(stream, args.since_ms, args.until_ms),
            "gateway": gateway_events(args.correlation, args.since_ms, args.until_ms),
            "scope": "Independent stage counts. No approval time or write status inferred."
        }, indent=2))
