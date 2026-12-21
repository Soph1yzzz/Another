"""Isolated end-to-end large artifact transport and real non-certifying Lean."""
import hashlib
from math_hub import uploads,prechecks
from test_v38_scheduling import hub,as_,IDS
from test_v391 import problem


def test_real_large_upload_precheck(hub):
    p=problem(hub)
    chunks=["-- "+("ℤ"*7000)+"\n"]*17+["theorem t : True := trivial\n"]
    source="".join(chunks)
    raw=source.encode("utf-8")
    assert len(raw)>342000
    u=uploads.begin_artifact_upload(hub,problem_id=p,expected_bytes=len(raw),
        expected_sha256=hashlib.sha256(raw).hexdigest(),idempotency_key="real-big",**as_(0))["upload_id"]
    offset=0
    for chunk in chunks:
        offset=uploads.append_artifact_chunk(hub,upload_id=u,offset=offset,
            content=chunk,**as_(0))["next_offset"]
    committed=hub.commit_result(problem_id=p,kind="lean_proof",title="real large",content="",
        upload_id=u,idempotency_key="real-big-commit",**as_(0))
    assert committed["content_hash"]==hashlib.sha256(raw).hexdigest()
    q=prechecks.request_lean_precheck(hub,artifact_id=committed["artifact_id"],
        target_declaration="t",formal_statement="theorem t : True",**as_(0))
    result=prechecks.process_next(hub.db)
    detail=prechecks.read_lean_precheck(hub,actor_id=IDS[0],precheck_id=q["precheck_id"])
    assert result["state"]=="CHECK_COMPLETED",detail
    assert detail["certification"] is False
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0
        assert conn.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==0
