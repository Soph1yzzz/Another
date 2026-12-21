import pytest
from math_hub import uploads
from test_v38_scheduling import hub, as_


def test_chunk_bytes_replay_and_owner(hub):
    pid = hub.register_problem(title="Chunks", original_statement="Test", source_ref="test",
                               idempotency_key="chunks", **as_(0))["problem_id"]
    uid = uploads.begin_artifact_upload(hub, problem_id=pid, idempotency_key="upload", **as_(0))["upload_id"]

    def append(offset, text, actor=0):
        return uploads.append_artifact_chunk(hub, upload_id=uid, offset=offset, content=text, **as_(actor))

    first = "α\x00β"
    end = len(first.encode())
    assert append(0, first)["next_offset"] == end
    assert append(end, "末")["next_offset"] == end + 3
    assert append(0, first)["next_offset"] == end + 3
    with pytest.raises(ValueError, match="replay conflict"):
        append(0, first + "x")
    with pytest.raises(ValueError, match="Unknown"):
        append(0, first, 1)
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT data FROM artifact_uploads WHERE upload_id=?", (uid,)).fetchone()[0] == (first + "末").encode()
