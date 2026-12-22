import json
from pathlib import Path
import runpy


def test_transport_report_time_and_redaction(tmp_path):
    report = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/transport_report.py"))
    line = (b"time=1970-01-01T09:00:01+09:00 status_code=502 rpc_method=tools/call "
            b"failure_source=client_internal upstream_response_received=false request_id=private")
    counts = report["tunnel_errors"]([line, line.replace(b"01+", b"02+"), b"bad status_code=502"], 1000, 2000)
    assert counts == {"http_502": 1, "tools_call_502": 1, "tools_call_client_internal_no_reply": 1}
    (tmp_path / "stub.jsonl").write_text("\n".join(
        json.dumps({"at_ms": t, "stage": s, "tool": "private"})
        for t, s in [(1000, "retire_started"), (1001, "private"), (2000, "retire_finished")]))
    assert report["gateway_events"](tmp_path, 1000, 2000) == {"retire_started": 1}
