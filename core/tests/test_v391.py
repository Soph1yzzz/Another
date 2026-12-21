import hashlib
import io
import json
import sys
import pytest
from math_hub import cli, uploads, prechecks
from math_hub.mcp_server import TOOLS, dispatch_tool
from math_hub.verifier import LeanRunResult
from test_v38_scheduling import hub, as_, IDS, archive, assign


def problem(hub):
    return hub.register_problem(title="test",original_statement="True",source_ref="test",idempotency_key="v391",**as_(0))["problem_id"]


def test_cp932(monkeypatch):
    raw=io.BytesIO()
    stream=io.TextIOWrapper(raw,encoding="cp932")
    monkeypatch.setattr(sys,"stdout",stream)
    cli._print({"error":"\u2124 \u2115 \u03b1"})
    stream.flush()
    assert json.loads(raw.getvalue())=={"error":"\u2124 \u2115 \u03b1"}


def test_large_upload_atomic_retry_and_auth(hub):
    p=problem(hub)
    chunks=["\u2124foo"*4000]*24
    data="".join(chunks)
    raw=data.encode()
    assert len(raw)>342000
    begin=dict(problem_id=p,expected_bytes=len(raw),expected_sha256=hashlib.sha256(raw).hexdigest(),idempotency_key="big",**as_(0))
    u=uploads.begin_artifact_upload(hub,**begin)["upload_id"]
    assert uploads.begin_artifact_upload(hub,**begin)["upload_id"]==u
    opts=dict(upload_id=u,problem_id=p,kind="lean_proof",title="large",content="",idempotency_key="commit",**as_(0))
    with pytest.raises(ValueError): hub.commit_result(**opts)
    with pytest.raises(ValueError): uploads.read_artifact_upload(hub,upload_id=u,actor_id=IDS[1])
    with pytest.raises(ValueError): uploads.append_artifact_chunk(hub,upload_id=u,offset=0,content="bad",**as_(1))
    offset=0
    for chunk in chunks:
        result=uploads.append_artifact_chunk(hub,upload_id=u,offset=offset,content=chunk,**as_(0))
        assert uploads.append_artifact_chunk(hub,upload_id=u,offset=offset,content=chunk,**as_(0))==result
        offset=result["next_offset"]
    with pytest.raises(ValueError): uploads.append_artifact_chunk(hub,upload_id=u,offset=0,content="bad",**as_(0))
    with pytest.raises(ValueError): hub.commit_result(**{**opts,"content":"different"})
    result=hub.commit_result(**opts)
    assert hub.commit_result(**opts)==result
    assert result["content_hash"]==hashlib.sha256(raw).hexdigest()
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT content FROM artifacts WHERE artifact_id=?",(result["artifact_id"],)).fetchone()[0]==data
        assert conn.execute("SELECT length(data) FROM artifact_uploads WHERE upload_id=?",(u,)).fetchone()[0]==0
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0


def test_upload_hash_mismatch_and_offset(hub):
    p=problem(hub)
    uid=uploads.begin_artifact_upload(hub,problem_id=p,expected_bytes=3,expected_sha256="0"*64,idempotency_key="bad",**as_(0))["upload_id"]
    for offset,chunk in [(1,"a"),(0,"aaaa"),(0,"a"*25000)]:
        with pytest.raises(ValueError): uploads.append_artifact_chunk(hub,upload_id=uid,offset=offset,content=chunk,**as_(0))
    uploads.append_artifact_chunk(hub,upload_id=uid,offset=0,content="abc",**as_(0))
    with pytest.raises(ValueError): hub.commit_result(problem_id=p,kind="note",title="bad",content="",upload_id=uid,idempotency_key="badcommit",**as_(0))


def test_open_upload_requires_explicit_seal(hub):
    p=problem(hub)
    args=dict(problem_id=p,idempotency_key="open",**as_(0))
    u=uploads.begin_artifact_upload(hub,**args)["upload_id"]
    offset=uploads.append_artifact_chunk(hub,upload_id=u,offset=0,content="\u2124",**as_(0))["next_offset"]
    opts=dict(problem_id=p,kind="note",title="open",content="",upload_id=u,idempotency_key="opencommit",**as_(0))
    with pytest.raises(ValueError): hub.commit_result(**opts)
    with pytest.raises(ValueError): uploads.seal_artifact_upload(hub,upload_id=u,expected_offset=1,**as_(0))
    sealed=uploads.seal_artifact_upload(hub,upload_id=u,expected_offset=offset,**as_(0))
    assert uploads.begin_artifact_upload(hub,**args)==sealed
    with pytest.raises(ValueError): uploads.append_artifact_chunk(hub,upload_id=u,offset=offset,content="x",**as_(0))
    assert hub.commit_result(**opts)["content_hash"]==sealed["expected_sha256"]


def test_precheck_has_no_certification(hub):
    p=problem(hub)
    a=hub.commit_result(problem_id=p,kind="lean_proof",title="test",content="theorem t : True := trivial",**as_(0))["artifact_id"]
    args=dict(artifact_id=a,target_declaration="t",formal_statement="theorem t : True",**as_(0))
    q=prechecks.request_lean_precheck(hub,**args)
    assert prechecks.request_lean_precheck(hub,**args)==q
    with pytest.raises(ValueError): prechecks.request_lean_precheck(hub,**{**args,**as_(1)})
    result=prechecks.process_next(hub.db,runner=lambda *a:LeanRunResult(0,"fine","", "fake"))
    assert result["state"]=="CHECK_COMPLETED" and result["certification"] is False
    assert prechecks.read_lean_precheck(hub,actor_id=IDS[0],precheck_id=q["precheck_id"])["certification"] is False
    with pytest.raises(ValueError): prechecks.read_lean_precheck(hub,actor_id=IDS[1],precheck_id=q["precheck_id"])
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0]==0
        assert conn.execute("SELECT count(*) FROM verification_jobs").fetchone()[0]==0


def test_catalog_new_tools(hub):
    names={x["name"] for x in TOOLS}
    assert len(names)==len(TOOLS)
    assert {"begin_artifact_upload","append_artifact_chunk","read_artifact_upload","request_lean_precheck","read_lean_precheck"}<=names
    p=problem(hub)
    result=dispatch_tool(hub,"begin_artifact_upload",dict(problem_id=p,expected_bytes=1,expected_sha256=hashlib.sha256(b"x").hexdigest(),idempotency_key="mcp"),actor_id=IDS[0],auth_token=IDS[0],session_id="test")
    assert result["next_offset"]==0
    with pytest.raises(ValueError): dispatch_tool(hub,"read_artifact_upload",dict(upload_id=result["upload_id"]),actor_id=IDS[1],auth_token=IDS[1],session_id="test")


def test_paged_target_retains_exact_hash(hub):
    from math_hub import research_cycle
    p=problem(hub)
    c=hub.propose_claim(problem_id=p,title="True",statement="True",**as_(0))["claim_id"]
    body="\u2124"*30000
    a=hub.commit_result(problem_id=p,claim_id=c,kind="note",title="large",content=body,**as_(0))["artifact_id"]
    full=research_cycle.get_lane_target(hub,c,a)
    compact=research_cycle.get_lane_target(hub,c,a,compact_content=True)
    assert full["target_hash"]==compact["target_hash"]
    assert compact["target"]["artifact"]["content_omitted"] is True
    p1=hub.read_artifact(a,offset=0,limit=20000)
    p2=hub.read_artifact(a,offset=p1["next_content_offset"])
    assert p1["content"]+p2["content"]==body and p2["next_content_offset"] is None


def test_high_backlog_reserves_audit(hub,monkeypatch):
    for i in range(10): archive(hub,i,audit=False)
    for i in range(10,20): archive(hub,i)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    assert assign(hub,0)["finalization_capacity"]==4
    assert assign(hub,2)["action"]=="LANE_REAUDIT"


def test_compact_finalization_preserves_hash(hub):
    from math_hub import finalization
    p,aid,_=archive(hub,1,audit=False)
    full=finalization.get_finalization_target(hub,aid)
    compact=finalization.get_finalization_target(hub,aid,compact_content=True)
    assert full["target_hash"]==compact["target_hash"]
    assert full["review_hash"]==compact["review_hash"]
    assert "content_omitted" in json.dumps(compact)
    assert finalization.list_finalization_queue(hub,p)


def test_upload_nonexistent_problem_ttl_quota_and_cross_problem(hub):
    from math_hub.models import NotFoundError
    with pytest.raises(NotFoundError):
        uploads.begin_artifact_upload(hub, problem_id="prob_missing", idempotency_key="miss", **as_(0))
    p1 = problem(hub)
    p2 = hub.register_problem(title="other", original_statement="1 + 1 = 2", source_ref="test2", idempotency_key="v391-p2", **as_(0))["problem_id"]
    assert p1 != p2
    u_ids = []
    for i in range(8):
        u_ids.append(uploads.begin_artifact_upload(hub, problem_id=p1, idempotency_key=f"q{i}", **as_(0))["upload_id"])
    with pytest.raises(ValueError, match="Actor upload quota"):
        uploads.begin_artifact_upload(hub, problem_id=p1, idempotency_key="q8", **as_(0))
    # Expire one upload and verify rejection + cleanup frees quota
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE artifact_uploads SET expires_at=1 WHERE upload_id=?", (u_ids[0],))
    with pytest.raises(ValueError, match="Unknown or expired"):
        uploads.read_artifact_upload(hub, actor_id=IDS[0], upload_id=u_ids[0])
    u_new = uploads.begin_artifact_upload(hub, problem_id=p1, idempotency_key="q8", **as_(0))["upload_id"]
    # Cross-problem commit rejected; open-mode seal + lost commit replay succeeds
    off = uploads.append_artifact_chunk(hub, upload_id=u_new, offset=0, content="theorem x : True := trivial", **as_(0))["next_offset"]
    sealed = uploads.seal_artifact_upload(hub, upload_id=u_new, expected_offset=off, **as_(0))
    assert uploads.seal_artifact_upload(hub, upload_id=u_new, expected_offset=off, **as_(0)) == sealed
    with pytest.raises(ValueError, match="another problem"):
        hub.commit_result(problem_id=p2, kind="lean_proof", title="wrong", content="", upload_id=u_new, idempotency_key="wrongp", **as_(0))
    committed = hub.commit_result(problem_id=p1, kind="lean_proof", title="ok", content="", upload_id=u_new, idempotency_key="okp", **as_(0))
    assert hub.commit_result(problem_id=p1, kind="lean_proof", title="ok", content="", upload_id=u_new, idempotency_key="okp", **as_(0)) == committed
    with pytest.raises(ValueError, match="already committed"):
        uploads.seal_artifact_upload(hub, upload_id=u_new, expected_offset=off, **as_(0))


def test_precheck_recovery_after_unavailable_and_interrupted(hub):
    p = problem(hub)
    a = hub.commit_result(problem_id=p, kind="lean_proof", title="t", content="theorem t : True := trivial", **as_(0))["artifact_id"]
    args = dict(artifact_id=a, target_declaration="t", formal_statement="theorem t : True", **as_(0))
    q = prechecks.request_lean_precheck(hub, **args)
    # Simulate ADMISSION_WAIT -> deferred queue
    r1 = prechecks.process_next(hub.db, runner=lambda *_: LeanRunResult(127, "", "low RAM", "unavailable", unavailable=True, resource_kind="ADMISSION_WAIT"))
    assert r1["state"] == "QUEUED" and r1["certification"] is False
    # Re-requesting preserves deferred retry and same precheck_id
    q2 = prechecks.request_lean_precheck(hub, **args)
    assert q2 == {"precheck_id": q["precheck_id"], "state": "QUEUED"}
    # Simulate crashed RUNNING precheck older than 600s -> INTERRUPTED -> re-queue -> CHECK_COMPLETED
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE lean_prechecks SET state='RUNNING', started_at=? WHERE precheck_id=?", (1.0, q["precheck_id"]))
    assert prechecks.process_next(hub.db, runner=lambda *_: LeanRunResult(0, "ok", "", "fake")) is None
    assert prechecks.read_lean_precheck(hub, actor_id=IDS[0], precheck_id=q["precheck_id"])["state"] == "INTERRUPTED"
    q3 = prechecks.request_lean_precheck(hub, **args)
    assert q3 == {"precheck_id": q["precheck_id"], "state": "QUEUED"}
    r2 = prechecks.process_next(hub.db, runner=lambda *_: LeanRunResult(0, "ok", "", "fake"))
    assert r2["state"] == "CHECK_COMPLETED" and r2["certification"] is False
    with hub.db.read_tx() as conn:
        assert conn.execute("SELECT count(*) FROM verification_evidence").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM verification_jobs").fetchone()[0] == 0


def test_scheduler_single_eligible_auditor_and_symmetric_quotas(hub, monkeypatch):
    from math_hub import research_cycle as rc, team
    # Roster: 3 GPT + 1 Neon -> cap = 3, only neon (IDS[1]) is eligible for audits where gpt-0 authored & gpt-2 reviewed
    roster4 = [IDS[0], IDS[2], IDS[4], IDS[1]]
    monkeypatch.setattr(team, "active", lambda conn, at: roster4)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE", "1")
    for i in range(10):
        p = hub.register_problem(title=f"Audit {i}", original_statement="True", source_ref="test", idempotency_key=f"aud{i}", **as_(0))["problem_id"]
        c = hub.propose_claim(problem_id=p, title="True", statement="True", math_result_kind="PROOF_CANDIDATE", **as_(0))["claim_id"]
        a = hub.commit_result(problem_id=p, claim_id=c, kind="proof", title="proof", content="True", **as_(0))["artifact_id"]
        h = rc.get_lane_target(hub, c, a)["target_hash"]
        rv = rc.record_lane_review(hub, claim_id=c, artifact_id=a, expected_target_hash=h, verdict="ALIGNED", checks={k: "ok" for k in rc.CHECKS}, **as_(2))
        rc.archive_research(hub, claim_id=c, artifact_id=a, expected_target_hash=h, review_id=rv["review_id"], disposition="PROOF_CANDIDATE", **as_(0))
    for i in range(10):
        archive(hub, 100 + i, audit=True)
    # All 3 GPTs request work first; 2 get FORMALIZE_OR_RETRY, 3rd must NOT starve the single eligible Neon auditor!
    assert assign(hub, 0)["action"] == "FORMALIZE_OR_RETRY"
    assert assign(hub, 2)["action"] == "FORMALIZE_OR_RETRY"
    assert assign(hub, 4) is None
    assert assign(hub, 1)["action"] == "LANE_REAUDIT"


def test_scheduler_symmetric_neon_first_quota(hub, monkeypatch):
    from math_hub import team
    # 3 Neon + 1 GPT roster at backlog=10 -> cap=3; 2 Neons take slots 1&2, 3rd Neon reserves slot 3 for GPT
    n3 = "neon-" + "6" * 32
    hub.register_actor(actor_id=n3, display_name=n3, role="AI", auth_token=n3)
    roster = [IDS[1], IDS[3], n3, IDS[0]]
    monkeypatch.setattr(team, "active", lambda conn, at: roster)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE", "1")
    for i in range(10):
        archive(hub, 200 + i, audit=True)
    assert assign(hub, 1)["finalization_capacity"] == 3
    assert assign(hub, 3)["finalization_capacity"] == 3
    from datetime import datetime, timezone
    from math_hub import scheduling as s
    with hub.db.write_tx() as conn:
        assert s.finalization_assignment(hub, conn, n3, datetime.now(timezone.utc)) is None
    assert assign(hub, 0)["finalization_capacity"] == 3


def test_compact_content_strict_bool(hub):
    from math_hub import research_cycle, finalization
    p, aid, _ = archive(hub, 300, audit=False)
    with hub.db.read_tx() as conn:
        row = conn.execute("SELECT claim_id, artifact_id FROM research_archives WHERE archive_id=?", (aid,)).fetchone()
    with pytest.raises(ValueError, match="boolean"):
        research_cycle.get_lane_target(hub, row["claim_id"], row["artifact_id"], compact_content="false")
    with pytest.raises(ValueError, match="boolean"):
        finalization.get_finalization_target(hub, aid, compact_content="false")
