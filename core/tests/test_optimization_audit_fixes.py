"""Independent-audit regression reproductions; never use live DBs."""
import json
from datetime import datetime,timezone,timedelta
import pytest
from math_hub import archive_cache as ac,finalization as f,research_cycle as r,v4_migration as vm
from math_hub import archive_storage as storage,exclusive_resources as er
from test_v38_scheduling import hub,archive,as_
import test_trust_boundary_fix as t
from test_exclusive_resources import candidate,pre
from math_hub import prechecks

@pytest.mark.parametrize("mutation",["attempt_update","attempt_delete","event_delete","event_update","attempt_insert"])
def test_shared_formal_invalidation(hub,mutation):
    h=hub;p=t._problem(h,"audit-shared")
    a,_,A,ha=t.source(h,p,"A","True")
    b,_,B,hb=t.source(h,p,"B","Also True")
    c,d=t.formal(h,p,"lemmaX")
    def submit(i,k):
        return f.submit_formalization(h,archive_id=i,expected_target_hash=k,formal_claim_id=c,formal_artifact_id=d,expected_formal_hash=r.get_lane_target(h,c,d)["target_hash"],**as_(0))["attempt_id"]
    x=submit(A,ha)
    j=h.request_verification(problem_id=p,claim_id=c,artifact_id=d,target_declaration="lemmaX",**as_(0))["job_id"]
    t.sign(h,j);vm.migrate(h.db)
    y=submit(B,hb)
    q0=f.get_finalization_target(h,A,attempt_id=x)["selected_attempt"]
    t.review(h,x,q0,"PASS",4)
    t.review(h,x,q0,"PASS",1)
    with h.db.write_tx() as q:
        ac.advisory_status(h,q,A)
        assert q.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(A,)).fetchone()
        if mutation=="attempt_update":q.execute("UPDATE formalization_attempts SET created_at='2000-01-01T00:00:00+00:00' WHERE attempt_id=?",(y,))
        elif mutation=="attempt_delete":q.execute("DELETE FROM formalization_attempts WHERE attempt_id=?",(y,))
        elif mutation=="event_delete":q.execute("DELETE FROM events WHERE entity_id=? AND event_type='FORMALIZATION_SUBMITTED'",(y,))
        elif mutation=="event_update":q.execute("UPDATE events SET payload_json=payload_json WHERE entity_id=? AND event_type='FORMALIZATION_SUBMITTED'",(y,))
        else:
            q.execute("DELETE FROM formalization_attempts WHERE attempt_id=?",(y,))
            ac.advisory_status(h,q,A)
            # Reinsert the shared target by copying all immutable fields of x,
            # with B's archive/audit/source and a fresh attempt ID.
            fields=q.execute("SELECT * FROM formalization_attempts WHERE attempt_id=?",(x,)).fetchone()
            # Direct row injection is an intentional robustness test.
            audit=q.execute("SELECT audit_id,target_hash FROM final_lane_audits WHERE archive_id=?",(B,)).fetchone()
            q.execute("INSERT INTO formalization_attempts(attempt_id,archive_id,audit_id,source_hash,formal_claim_id,formal_artifact_id,formal_hash,actor_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("audit-test-insert",B,audit[0],audit[1],c,d,fields["formal_hash"],fields["actor_id"],"2000-01-01T00:00:00+00:00"))
        assert not q.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(A,)).fetchone()
        live=f._archive_status(h,q,A,advisory=True,scheduler=True)
        cached=ac.advisory_status(h,q,A)
        assert [a["status"] for a in live["attempts"]]==[a["status"] for a in cached["attempts"]]

def test_claimless_attachment_and_index_damage(hub):
    p,A,_=archive(hub,501)
    q,_,_=archive(hub,502)
    art=hub.commit_result(problem_id=q,kind="note",title="unrelated",content="abc",**as_(0))["artifact_id"]
    from math_hub.db import sha256_text
    with hub.db.write_tx() as c:
        ac.advisory_status(hub,c,A)
        c.execute("INSERT INTO artifact_attachments VALUES(?,?,?,?,?)",(art,"note.txt","note",sha256_text("abc"),b"abc"))
        c.execute("UPDATE artifact_attachments SET sha256=sha256 WHERE artifact_id=?",(art,))
        c.execute("DELETE FROM artifact_attachments WHERE artifact_id=?",(art,))
        assert c.execute("SELECT 1 FROM archive_status_cache WHERE archive_id=?",(A,)).fetchone()
        source=c.execute("SELECT claim_id FROM research_archives WHERE archive_id=?",(A,)).fetchone()[0]
        c.execute("INSERT INTO archive_cache_claim_dependencies VALUES(?,?)",(A,"other"))
        c.execute("DELETE FROM archive_cache_claim_dependencies WHERE archive_id=? AND claim_id=?",(A,source))
        c.execute("UPDATE claims SET title='changed' WHERE claim_id=?",(source,))
        assert not ac._index_valid(c,A)
        assert ac.advisory_status(hub,c,A)["status"]=="BLOCKED_OR_STALE"

def test_backoff_hint(hub):
    args=candidate(hub,503)
    job=hub.request_verification(**args)["job_id"]
    pc=prechecks.request_lean_precheck(hub,**pre(args))["precheck_id"]
    future=(datetime.now(timezone.utc)+timedelta(seconds=60)).isoformat()
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO verification_retry_state VALUES(?,?,?,?)",(job,1,future,"[]"))
        c.execute("INSERT INTO lean_precheck_retry_state VALUES(?,?,?,?,?)",(pc,4096,0,0,"ADMISSION_WAIT"))
        c.execute("UPDATE lean_precheck_retry_state SET ready_at=? WHERE precheck_id=?",(datetime.now(timezone.utc).timestamp()+60,pc))
    assert not er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE verification_retry_state SET ready_at='2000-01-01T00:00:00+00:00'")
    assert er.has_pending_stages(hub.db)
    with hub.db.write_tx() as c:
        c.execute("UPDATE verification_retry_state SET ready_at=?",(future,))
        c.execute("UPDATE lean_precheck_retry_state SET ready_at=0")
    assert er.has_pending_stages(hub.db)

def test_type_strict_novelty(hub):
    from test_archive_storage import large_archive
    aid,_=large_archive(hub)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        snap=json.loads(row["snapshot_json"]);snap["novelty"]["certified_novel"]=False
        c.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(json.dumps(snap),aid))
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.compact(c,row)
        env=json.loads(c.execute("SELECT snapshot_json FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0])
        env["novelty"]["certified_novel"]=0
        c.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(json.dumps(env),aid))
    from math_hub.models import ConflictError
    with pytest.raises(ConflictError):r.read_research_archive(hub,aid)

def test_stop_request_is_checked_in_writer(hub):
    from math_hub.verifier import TrustedLeanVerifier
    args=candidate(hub,504)
    job=hub.request_verification(**args)["job_id"]
    pc=prechecks.request_lean_precheck(hub,**pre(args))["precheck_id"]
    def stop(): return True
    assert TrustedLeanVerifier(hub.db,secret=b"test").process_next_job(stop_requested=stop) is None
    assert prechecks.process_next(hub.db,stop_requested=stop) is None
    with hub.db.read_tx() as c:
        assert c.execute("SELECT status FROM verification_jobs WHERE job_id=?",(job,)).fetchone()[0]=="QUEUED"
        assert c.execute("SELECT state FROM lean_prechecks WHERE precheck_id=?",(pc,)).fetchone()[0]=="QUEUED"

def test_compressed_listing_rejects_fabricated_metadata(hub):
    from test_archive_storage import large_archive
    from math_hub.models import ConflictError
    aid,_=large_archive(hub)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.compact(c,row)
        env=json.loads(c.execute("SELECT snapshot_json FROM research_archives WHERE archive_id=?",(aid,)).fetchone()[0])
        env["novelty"]={"classification":"fabricated"}
        c.execute("UPDATE research_archives SET snapshot_json=? WHERE archive_id=?",(json.dumps(env),aid))
    with pytest.raises(ConflictError):r.list_research_archive(hub)

def test_oversize_blob_rejected_before_materialization(hub,monkeypatch):
    from test_archive_storage import large_archive
    from math_hub.models import ConflictError
    aid,_=large_archive(hub)
    with hub.db.write_tx() as c:
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        assert storage.compact(c,row)
        c.execute("UPDATE archive_snapshot_payloads SET compressed=zeroblob(2097152) WHERE archive_id=?",(aid,))
    monkeypatch.setattr(storage,"MAX_RAW",1048576)
    statements=[]
    with hub.db.read_tx() as c:
        c.set_trace_callback(statements.append)
        row=c.execute("SELECT * FROM research_archives WHERE archive_id=?",(aid,)).fetchone()
        with pytest.raises(ConflictError):storage.raw_snapshot(c,row)
    assert not any("SELECT sha256,raw_bytes,compressed FROM" in sql for sql in statements)

def test_prefetched_page_does_not_survive_consumer_write(hub):
    _,a,_=archive(hub,601)
    _,b,_=archive(hub,602)
    with hub.db.write_tx() as c:
        ac.advisory_status(hub,c,a);ac.advisory_status(hub,c,b)
        stream=ac.advisory_scan(hub,c)
        first=next(stream)["archive_id"]
        other=b if first==a else a
        source=c.execute("SELECT claim_id FROM research_archives WHERE archive_id=?",(other,)).fetchone()[0]
        c.execute("UPDATE claims SET title='changed' WHERE claim_id=?",(source,))
        result=next(stream)
        assert result["archive_id"]==other and result["status"]=="BLOCKED_OR_STALE"

@pytest.mark.parametrize("column",["claim_id","problem_id"])
def test_invalid_cache_index_blob_is_miss(hub,column):
    _,aid,_=archive(hub,701)
    table="archive_cache_claim_dependencies" if column=="claim_id" else "archive_cache_dependencies"
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        c.execute(f"UPDATE {table} SET {column}=x'616263' WHERE archive_id=?",(aid,))
        assert not ac._index_valid(c,aid)
        assert list(ac.advisory_scan(hub,c))==[original]
        assert ac._index_valid(c,aid)

def test_summary_corruption_is_miss(hub):
    _,aid,_=archive(hub,702)
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        forged={**original,"status":"FORMALLY_CERTIFIED","attempts":[{"status":"FORMALLY_CERTIFIED","attempt_id":"fabricated"}]}
        c.execute("UPDATE archive_status_cache SET payload_json=? WHERE archive_id=?",(json.dumps(forged),aid))
        assert not ac._index_valid(c,aid)
        assert list(ac.advisory_scan(hub,c))==[original]
        assert ac._index_valid(c,aid)


@pytest.mark.parametrize("timestamp",[b"2028-01-01T00:00:00+00:00","not-a-date","2030-10-01"])
@pytest.mark.parametrize("page",[False,True])
def test_malformed_cache_time_is_safe_miss(hub,timestamp,page):
    _,aid,_=archive(hub,703)
    with hub.db.write_tx() as c:
        original=ac.advisory_status(hub,c,aid)
        c.execute("UPDATE archive_status_cache SET computed_at=? WHERE archive_id=?",(timestamp,aid))
        result=list(ac.advisory_scan(hub,c))[0] if page else ac.advisory_status(hub,c,aid)
        assert result==original and ac._index_valid(c,aid)
        repaired=c.execute("SELECT computed_at FROM archive_status_cache WHERE archive_id=?",(aid,)).fetchone()[0]
        assert repaired!=timestamp

def test_r2_rebuild_explicit_retry_after_failure(hub,tmp_path,monkeypatch):
    import sys,importlib.util
    from pathlib import Path
    from math_hub import v4_ngram as r2
    vm.migrate(hub.db)
    with hub.db.write_tx() as c:r2.install(c)
    path=Path(__file__).resolve().parents[1]/"scripts"/"compact_archives.py"
    spec=importlib.util.spec_from_file_location("compact_retry_test",path)
    script=importlib.util.module_from_spec(spec);spec.loader.exec_module(script)
    original=r2.atomic_json
    calls=[]
    def fail_once(path,payload):
        calls.append(payload[0] if isinstance(payload,list) else None)
        if len(calls)==1:raise RuntimeError("injected index publication failure")
        return original(path,payload)
    monkeypatch.setattr(r2,"atomic_json",fail_once)
    def args(n):
        monkeypatch.setattr(sys,"argv",[str(path),"restore","--db",str(hub.db.db_path),"--backup",str(tmp_path/f"backup-{n}.db"),"--offline-confirm","--rebuild-r2"])
    args(1)
    with pytest.raises(RuntimeError,match="injected"):script.main()
    args(2)
    script.main()
    assert len(calls)==2 and calls[0]!=calls[1] and all(calls)
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(hub.db.db_path,isolation_level=None)) as c:
        c.row_factory=sqlite3.Row
        assert r2.stamp(c) and r2.refresh(c)==calls[1]
