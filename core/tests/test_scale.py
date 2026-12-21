import hashlib
import json
import sqlite3
import pytest
from math_hub import io_pressure, literal_index, uploads, tx_observe
from math_hub.models import ConflictError
from test_team_audit import h


def test_worker_preflight_read_only(h, monkeypatch):
    svc, ids, work, p = h
    import math_hub.mcp_server as m
    monkeypatch.setattr(m, "_mode", lambda svc: True)
    a = work(0, "propose_claim", problem_id=p, title="first", statement="A")["claim_id"]
    b = work(0, "propose_claim", problem_id=p, title="second", statement="B", dependencies=[a])["claim_id"]
    with svc.db.read_tx() as conn:
        before = conn.execute("PRAGMA data_version").fetchone()[0]
        result = work(0, "get_research_identity", check_dependencies=dict(
            problem_id=p, dependencies=[a, b]))["dependency_check"]
        assert result["depth"] == 2 and result["node_count"] == 3 and result["edges"] == 3
        assert result["longest_path"] == [b+"@1", a+"@1"]
        assert before == conn.execute("PRAGMA data_version").fetchone()[0]


def test_expired_draft_recovery(h):
    svc, ids, work, p = h
    def begin(key):
        return uploads.begin_artifact_upload(svc, actor_id=ids[0], session_id="s",
            problem_id=p, idempotency_key=key)["upload_id"]
    old = begin("first")
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE artifact_uploads SET data=?,expires_at=0 WHERE upload_id=?", (b"draft",old))
    assert begin("first") != old
    for n in range(7):
        assert begin(str(n)) == begin(str(n))
    with pytest.raises(ValueError,match="quota"):
        begin("overflow")
    with svc.db.read_tx() as conn:
        assert conn.execute("SELECT data FROM artifact_uploads WHERE upload_id=?", (old,)).fetchone()[0] == b"draft"


def test_snapshot_race_no_writer_fallback(h):
    svc, _, _, p = h
    def prepare(c):
        with svc.db.write_tx() as other:
            other.execute("UPDATE problems SET title=title||'a' WHERE problem_id=?", (p,))
    with pytest.raises(ConflictError,match="NEXT_SNAPSHOT_CHANGED"):
        with svc.db.prepared_write_tx(prepare,lambda *_:pytest.fail(),retries=1,require_prepared=True):
            pytest.fail()


def test_pressure_does_not_starve(monkeypatch):
    tick = [100.]
    monkeypatch.setattr(io_pressure.time, "monotonic", lambda:tick[0])
    for name in ("_pause_until","_next_probe","_heavy_after","_latest"):
        monkeypatch.setattr(io_pressure,name,{} if name=="_latest" else 0)
    io_pressure._record({"queue":9})
    assert not io_pressure.disk_busy()
    io_pressure._record({"read_ms":101})
    assert io_pressure.disk_busy()
    tick[0]+=7
    io_pressure._record({"queue":11})
    assert not io_pressure.disk_busy()


def test_index_postfilter_and_new_content(tmp_path):
    conn=sqlite3.connect(":memory:",uri=True)
    conn.execute("CREATE TABLE artifacts(artifact_id,title,content,created_at,content_hash)")
    def add(i,t,c):
        conn.execute("INSERT INTO artifacts VALUES(?,?,?,0,?)",(i,t,c,hashlib.sha256(c.encode()).hexdigest()))
    add("a","x","foo ... bar")
    add("b","foo bar","title match")
    add("c","y","foo bar")
    path=tmp_path/"test.db"
    sha=literal_index.build(conn,path)
    path.rename(tmp_path/(sha+".sqlite"))
    add("d","z","new FOO BAR")
    sql="""SELECT * FROM (SELECT title,content,created_at,artifact_id FROM artifacts)
        WHERE instr(lower(title),?)>0 OR instr(lower(content),?)>0"""
    args=("foo bar",)*2
    new,params=literal_index.candidates(conn,sql,args,args[0],folder=tmp_path)
    assert new!=sql and conn.execute(new,params).fetchall()==conn.execute(sql,args).fetchall()
    conn.close()


def test_observer_no_raw_worker(tmp_path, monkeypatch):
    monkeypatch.setattr(tx_observe,"_ROOT",tmp_path)
    monkeypatch.setattr(tx_observe,"_LOG",tmp_path)
    raw="neon-"+"a"*32
    with pytest.raises(sqlite3.OperationalError):
        with tx_observe.trace_dispatch({"another/call_ref":"12345678:1"},
                "commit_result",tmp_path/"data"/"research_hub.db"):
            tx_observe.bind_worker(raw)
            raise sqlite3.OperationalError("secret")
    text=next(tmp_path.glob("*.jsonl")).read_text()
    assert raw not in text and "secret" not in text
    assert json.loads(text.splitlines()[-1])["researcher"]==hashlib.sha256(raw.encode()).hexdigest()[:16]
