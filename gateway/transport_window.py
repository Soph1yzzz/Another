"""Read local tunnel and GPT trace files. Times must include a UTC offset.

python -B transport_window.py tunnel.log gpt.jsonl --start 2026-01-01T12:00Z --end 2026-01-01T12:10Z
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re


def timestamp(s):
    t = datetime.fromisoformat(s)
    if t.utcoffset() is None:
        raise ValueError
    return round(t.timestamp() * 1000)


def tunnel_event(line):
    stamp = timestamp(line.split(" ", 1)[0].removeprefix("time="))
    if 'msg="dispatcher forwarded command to MCP server"' in line:
        return stamp, "forwarded"
    if 'msg="dispatcher acknowledged notification with control plane"' in line:
        return stamp, "notification_ack"
    if 'msg="dispatcher received MCP upstream error; posted error response to control plane"' not in line:
        return stamp, None
    fields = dict(re.findall(r" (rpc_method|status_code|upstream_response_received)=([^\s]+)", line))
    method = fields.get("rpc_method")
    if method not in ("initialize", "notifications/initialized", "server/discover", "tools/call"):
        method = "other"
    status = fields.get("status_code")
    if status == "502" and fields.get("upstream_response_received") == "false":
        return stamp, "502_no_response." + method
    if status == "400" and method == "server/discover":
        return stamp, "discover_400"
    return stamp, "other_error"


def gateway_event(line):
    r = json.loads(line)
    if not isinstance(r, dict) or r.get("family") != "gpt" or type(r.get("at_ms")) is not int:
        raise ValueError
    stage = r.get("stage")
    if stage == "envelope_parsed":
        kind = r.get("type")
        stage = "parsed." + (kind if kind in ("initialize", "tools_call", "server_discover",
                                               "initialized_notification") else "other")
    elif stage == "tool_admitted":
        stage = "admitted.commit_result" if r.get("tool") == "commit_result" else "admitted.other"
    elif stage == "http_finished_local":
        code = r.get("status")
        stage = "http_2xx" if type(code) is int and 200 <= code < 300 else "http_other"
    elif stage not in ("gateway_error", "http_entered", "http_closed_early", "backend_reply",
                       "backend_outcome_unknown", "backend_tool_error", "backend_not_dispatched"):
        stage = None
    return r["at_ms"], stage


def summarize(tunnel, gateway, start, end):
    first, stop = timestamp(start), timestamp(end)
    if not 0 < stop - first <= 86_400_000:
        raise ValueError
    zone = datetime.fromisoformat(start).tzinfo
    minutes = defaultdict(Counter)
    totals, invalid = Counter(), Counter()
    for name, stream, parse in (("tunnel", tunnel, tunnel_event), ("gateway", gateway, gateway_event)):
        for line in stream:
            try:
                stamp, label = parse(line)
            except (ValueError, OverflowError, RecursionError):
                invalid[name] += 1
                continue
            if label and first <= stamp < stop:
                key = name + "." + label
                totals[key] += 1
                minute = datetime.fromtimestamp(stamp / 1000, zone)
                minutes[minute.isoformat(timespec="minutes")][key] += 1
    return {"totals": totals, "minutes": minutes, "unparsed_in_files": invalid,
            "scope": "Independent event counts in [start,end). No request matching or proof of delivery, execution or commit. Missing events may reflect gaps or rotation."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tunnel", type=Path)
    parser.add_argument("gateway", type=Path)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    args = parser.parse_args()
    try:
        with args.tunnel.open(encoding="utf-8-sig", errors="replace") as a, \
                args.gateway.open(encoding="utf-8-sig", errors="replace") as b:
            print(json.dumps(summarize(a, b, args.start, args.end), sort_keys=True))
    except (OSError, ValueError, OverflowError):
        parser.error("Check local files and offset-aware time range (maximum 24 hours).")
