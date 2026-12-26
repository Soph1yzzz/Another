import json
import unittest

from transport_window import summarize, timestamp


START = "2026-01-01T12:00:00+09:00"
END = "2026-01-01T12:02:00+09:00"


def error(method, status):
    return (f'time={START} level=WARN msg="dispatcher received MCP upstream error; posted error response to control plane" '
            f'cmd_request_id=PRIVATE rpc_method={method} status_code={status} upstream_response_received=false')


def event(stage, **fields):
    return json.dumps(dict(at_ms=timestamp(START), family="gpt", stage=stage, request_fp="PRIVATE") | fields)


class TransportWindow(unittest.TestCase):
    def test_independent_events_same_time(self):
        tunnel = [error("initialize", 502), error("server/discover", 400),
                  f'time={START} msg="dispatcher forwarded command to MCP server"']
        gateway = [event("envelope_parsed", type="initialize"), event("http_finished_local", status=200)]
        result = summarize(tunnel, gateway, START, END)
        self.assertEqual(result["totals"], {"tunnel.502_no_response.initialize": 1,
                         "tunnel.discover_400": 1, "tunnel.forwarded": 1,
                         "gateway.parsed.initialize": 1, "gateway.http_2xx": 1})
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_bounds_malformed_and_untrusted_names(self):
        gateway = ["PRIVATE", "[]", event("tool_admitted", tool="PRIVATE"),
                   event("tool_admitted", tool="commit_result", at_ms=timestamp("2026-01-01T03:01Z")),
                   event("gateway_error", at_ms=timestamp(END)), event("PRIVATE")]
        result = summarize([error("PRIVATE", 502)], gateway, START, END)
        self.assertEqual(result["unparsed_in_files"], {"gateway": 2})
        self.assertEqual(result["minutes"]["2026-01-01T12:01+09:00"], {"gateway.admitted.commit_result": 1})
        self.assertNotIn("gateway.gateway_error", result["totals"])
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_reject_ambiguous_or_reversed_time(self):
        for start in ("2026-01-01T12:00", END, "2025-12-30T12:00Z"):
            with self.assertRaises(ValueError):
                summarize([], [], start, END)
