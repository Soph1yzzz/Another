"""Read preparation is advisory; a concurrent commit invalidates its output."""
import sqlite3
import pytest
from math_hub import archive_cache as ac, finalization as f
from test_v38_scheduling import hub, archive

def test_prepare_scan_does_not_write_and_publish_matches(hub,monkeypatch):
    _,aid,_=archive(hub,101)
    calls=[]
    actual=f._archive_status
    def counted(*args,**kw):
        calls.append(args[2])
        return actual(*args,**kw)
    monkeypatch.setattr(f,"_archive_status",counted)
    def prepare(c):
        c.execute("PRAGMA query_only=ON")
        try: return ac.prepare_scan(hub,c)
        finally: c.execute("PRAGMA query_only=OFF")
    with hub.db.prepared_write_tx(prepare,ac._publish) as c:
        assert c.execute("SELECT count(*) FROM archive_status_cache").fetchone()[0]==1
        cached=ac.advisory_status(hub,c,aid)
        assert cached["status"]=="FORMALIZATION_QUEUE"
    assert calls==[aid]

def test_intervening_commit_discards_snapshot(hub):
    p,aid,_=archive(hub,102)
    prepared=[]
    published=[]
    def prepare(c):
        rows=ac.prepare_scan(hub,c)
        assert rows
        prepared.append(rows)
        with hub.db.write_tx() as writer:
            writer.execute("UPDATE problems SET updated_at=updated_at||'x' WHERE problem_id=?",(p,))
        return rows
    with hub.db.prepared_write_tx(prepare,lambda c,r:published.extend(r),retries=0) as c:
        assert c.execute("SELECT count(*) FROM archive_status_cache").fetchone()[0]==0
        assert c.execute("SELECT updated_at FROM problems WHERE problem_id=?",(p,)).fetchone()[0].endswith("x")
    assert len(prepared)==1 and published==[]

def test_prepared_write_rollback(hub):
    _,aid,_=archive(hub,103)
    with pytest.raises(RuntimeError,match="abort"):
        with hub.db.prepared_write_tx(lambda c:ac.prepare_scan(hub,c),ac._publish) as c:
            assert c.execute("SELECT count(*) FROM archive_status_cache").fetchone()[0]==1
            raise RuntimeError("abort")
    with hub.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM archive_status_cache").fetchone()[0]==0


def test_preparation_cannot_mutate_database(hub):
    p,_,_=archive(hub,105)
    def prepare(c):
        c.execute("UPDATE problems SET title='not allowed' WHERE problem_id=?",(p,))
    with pytest.raises(sqlite3.OperationalError,match="readonly"):
        with hub.db.prepared_write_tx(prepare,lambda c,r:None):
            pytest.fail("read-only violation accepted")
    with hub.db.read_tx() as c:
        assert c.execute("SELECT title FROM problems WHERE problem_id=?",(p,)).fetchone()[0]!="not allowed"

def test_dispatch_discards_stale_lane_preparation(hub,monkeypatch):
    from math_hub import research_cycle as r, team
    from test_v38_scheduling import as_
    from test_exclusive_resources import candidate
    q=candidate(hub,106)
    target={k:q[k] for k in ("claim_id","artifact_id")}
    h=r.get_lane_target(hub,**target)["target_hash"]
    r.request_lane_review(hub,**target,expected_target_hash=h,disposition="PROOF_CANDIDATE",**as_(0))
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    actual=r._queue_entries
    changed=[]
    def scan(*args,**kwargs):
        for entry in actual(*args,**kwargs):
            yield entry
        if not changed:
            changed.append(True)
            r.record_lane_review(hub,**target,expected_target_hash=h,verdict="ALIGNED",checks={k:"checked" for k in r.CHECKS},**as_(1))
    monkeypatch.setattr(r,"_queue_entries",scan)
    result=r.next_research_problem(hub,**as_(0))
    assert changed and result["action"]=="ARCHIVE_READY"
    assert result["target_hash"]==h


def test_accounting_updates_preserve_advisory_cache(hub,monkeypatch):
    p,aid,_=archive(hub,108)
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        c.execute("UPDATE problems SET budget_reserved=budget_reserved+1,updated_at=updated_at||'x' WHERE problem_id=?",(p,))
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        assert ac.advisory_status(hub,c,aid)==original
        c.execute("UPDATE problems SET original_statement=original_statement||' changed' WHERE problem_id=?",(p,))
        assert not c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        assert ac.advisory_status(hub,c,aid)["status"]=="BLOCKED_OR_STALE"

def test_event_repairs_invalidate_advisory_cache(hub):
    p,aid,_=archive(hub,109)
    with hub.db.write_tx() as c:
        ac.advisory_status(hub,c,aid)
        event=c.execute("SELECT event_id FROM events WHERE problem_id=? AND event_type='CLAIM_PROPOSED' LIMIT 1",(p,)).fetchone()[0]
        c.execute("UPDATE events SET payload_json=payload_json WHERE event_id=?",(event,))
        assert not c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        ac.advisory_status(hub,c,aid)
        c.execute("UPDATE problems SET title=title WHERE problem_id=?",(p,))
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        hub.db.record_event(c,problem_id=p,entity_type="diagnostic",entity_id="test",event_type="TEST_DIAGNOSTIC",payload={},actor_id="local-operator",session_id="test")
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()


def test_unrelated_claim_and_event_do_not_clear_exact_summary(hub):
    from test_v38_scheduling import as_
    p,aid,_=archive(hub,110)
    with hub.db.write_tx() as c:
        first=ac.advisory_status(hub,c,aid)
        source=c.execute("SELECT claim_id FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0]
        assert c.execute("SELECT 1 FROM archive_cache_claim_dependencies WHERE archive_id=? AND claim_id=?",(aid,source)).fetchone()
    other=hub.propose_claim(problem_id=p,title="unrelated",statement="True",**as_(0))["claim_id"]
    assert source!=other
    hub.commit_result(problem_id=p,claim_id=other,kind="note",title="unrelated",content="independent note",**as_(0))
    with hub.db.write_tx() as c:
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        assert ac.advisory_status(hub,c,aid)==first
        c.execute("UPDATE claims SET content_hash='changed' WHERE claim_id=?",(source,))
        assert not c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()

def test_historical_dependencies_and_alternative_witnesses_in_closure(hub):
    from test_v390_scale import add_job
    from test_v38_scheduling import as_
    from math_hub import research_cycle as rc
    p,aid,_=archive(hub,111)
    q,_,_=archive(hub,112)
    dep,_,_=add_job(hub,q,"historical")
    formal,art,_=add_job(hub,p,"formal",[dep+"@1"])
    target=f.get_finalization_target(hub,aid)
    f.submit_formalization(hub,archive_id=aid,expected_target_hash=target["target_hash"],formal_claim_id=formal,formal_artifact_id=art,expected_formal_hash=rc.get_lane_target(hub,formal,art)["target_hash"],**as_(0))
    with hub.db.write_tx() as c:
        ac.advisory_status(hub,c,aid)
        ids={r[0] for r in c.execute("SELECT claim_id FROM archive_cache_claim_dependencies WHERE archive_id=?",(aid,))}
        assert {formal,dep}<=ids
        c.execute("UPDATE claims SET alignment_status='UNVERIFIED' WHERE claim_id=?",(dep,))
        assert not c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()


def test_unrelated_verifier_evidence_preserves_exact_cache(hub,monkeypatch):
    from test_v390_scale import add_job
    from math_hub import verifier as v
    p,aid,_=archive(hub,113)
    _,_,job=add_job(hub,p,"unrelated lean")
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
    monkeypatch.setattr(v,"_lean_runner_once",lambda *a,**k:v.LeanRunResult(1,"","test failure","test"))
    assert v.TrustedLeanVerifier(hub.db,secret=b"test").process_next_job()["job_id"]==job
    with hub.db.write_tx() as c:
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
        assert ac.advisory_status(hub,c,aid)==original
        c.execute("UPDATE verification_evidence SET verdict=verdict WHERE job_id=?",(job,))
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()
