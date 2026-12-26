"""Independent remaining D2 release gates (disposable DBs)."""
import json
import pytest
from math_hub import v4_migration as migration,v4_composition as comp,v4_graph as graph,another
from math_hub.models import ConflictError
from test_v400_d2_audit import hub,as_,_scope,_problem,_add_signed_evidence
from math_hub.db import canonical_json,sha256_text

def test_h07_stale_transitive_pin_not_eligible(hub):
    p=_problem(hub,"stale transitive")
    migration.migrate(hub.db)
    d=hub.propose_claim(problem_id=p,title="D",statement="True",formal_statement="theorem d : True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    da=hub.commit_result(problem_id=p,claim_id=d["claim_id"],kind="lean_proof",title="D",content="theorem d : True := trivial",**as_(0))
    _add_signed_evidence(hub,p,d["claim_id"],da["artifact_id"],"d")
    c=hub.propose_claim(problem_id=p,title="L",statement="True",formal_statement="theorem l : True",dependencies=[d["claim_id"]+"@1"],math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="L",content="import HubDep_"+da["content_hash"]+"\ntheorem l : True := d",**as_(0))
    ev,_=_add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"l")
    assert comp.composition_profile(hub,c["claim_id"],a["artifact_id"],{"destination_problem_id":p})["candidates"][0]["eligible"]
    # Simulated current dependency mutation in an isolated DB only, preserving
    # signed immutable evidence and its old pinned dependency.
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE claims SET version=2,content_hash=?,formal_status='UNVERIFIED' WHERE claim_id=?",("a"*64,d["claim_id"]))
    result=comp.composition_profile(hub,c["claim_id"],a["artifact_id"],{"destination_problem_id":p})
    print("H07 stale dependency",result["candidates"][0]["status"],result["import_lines"])
    assert not result["candidates"][0]["eligible"] and not result["import_lines"]

def test_c04_candidate_count_even_ineligible_rows(hub):
    p=_problem(hub,"budget ineligible")
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="L",statement="True",formal_statement="theorem l : True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="L",content="theorem l : True := trivial",**as_(0))
    _add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"l",created_at="2026-12-12T00:00:00+00:00")
    for i in range(5):
        _add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"l",toolchain="obsolete profile",created_at="2026-12-12T00:00:0"+str(i+1)+"+00:00")
    budget=comp._CompositionBudget(max_candidates=3)
    result=comp.composition_profile(hub,c["claim_id"],a["artifact_id"],{"destination_problem_id":p},budget_override=budget)
    print("C04 candidates",budget.candidates,result["status"])
    assert result["status"]=="UNKNOWN" and "CANDIDATE_BUDGET_EXCEEDED" in result["diagnostics"]

def test_c03_search_cursor_after_new_event(hub):
    p=_problem(hub,"stale cursor")
    migration.migrate(hub.db)
    for i in range(2):
        a=hub.commit_result(problem_id=p,kind="note",title="alpha",content="alpha",**as_(0))
        another.record_strategy_outcome(hub,artifact_id=a["artifact_id"],strategy="alpha",outcome="FAILED",findings="alpha",limitations="test",transferable="no",idempotency_key="strategy"+str(i),**as_(0))
    result=another.search_research_knowledge(hub,query="alpha",problem_id=p,view="evidence",limit=1)
    assert result["next_cursor"]
    graph.record_research_plan(hub,p,"new-event",[{"op":"goal_revision","local_id":"g","statement":"new","scope":_scope()}],**as_(0))
    with pytest.raises(ConflictError):
        another.search_research_knowledge(hub,query="alpha",problem_id=p,view="evidence",limit=1,cursor=result["next_cursor"])

def test_c02_scoped_search_whole_response_cap(hub):
    p=_problem(hub,"large unicode")
    migration.migrate(hub.db)
    for i in range(20):
        a=hub.commit_result(problem_id=p,kind="note",title="large",content=str(i),**as_(0))
        another.record_strategy_outcome(hub,artifact_id=a["artifact_id"],strategy="large",outcome="FAILED",findings=chr(0x3042)*600,limitations=chr(0x3044)*600,transferable="no",idempotency_key="strategy"+str(i),**as_(0))
    result=another.search_research_knowledge(hub,query="large",problem_id=p,view="evidence",limit=20)
    size=len(canonical_json(result).encode("utf-8"))
    print("C02 response bytes",size)
    assert size<=24576

def test_c04_read_snapshot_does_not_pin_wal_and_rejects_non_event_write(hub):
    from math_hub.v4_read import advisory_snapshot
    p=_problem(hub,"optimistic")
    migration.migrate(hub.db)
    with pytest.raises(ConflictError,match="snapshot changed"):
        with advisory_snapshot(hub.db) as reader:
            assert reader.execute("SELECT title FROM problems WHERE problem_id=?",(p,)).fetchone()
            assert not reader.conn.in_transaction
            with hub.db.write_tx() as c:
                c.execute("UPDATE problems SET title='changed' WHERE problem_id=?",(p,))
            c=hub.db._connect()
            try:
                busy,log,done=c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                assert busy==0 and log==done
            finally:c.close()

def test_h08_comment_only_import_never_matches(hub):
    p=_problem(hub,"masked import")
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="L",statement="True",formal_statement="theorem l : True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="L",content="theorem l : True := trivial",**as_(0))
    _add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"l")
    advice=comp.composition_profile(hub,c["claim_id"],a["artifact_id"],{"destination_problem_id":p})
    parent=hub.propose_claim(problem_id=p,title="P",statement="True",formal_statement="theorem p : True",dependencies=[c["claim_id"]+"@1"],math_result_kind="PROOF_CANDIDATE",**as_(0))
    check={"plan_digest":advice["plan_digest"],"refs":[{"claim_id":c["claim_id"],"artifact_id":a["artifact_id"]}]}
    result=hub.commit_result(problem_id=p,claim_id=parent["claim_id"],kind="lean_proof",title="P",content="/-\\nimport HubDep_"+a["content_hash"]+"\\n-/\\ntheorem p : True := trivial",composition_check=check,**as_(0))
    assert result["composition_check"]["status"]=="IMPORT_MISMATCH"
    assert hub.read_artifact(result["artifact_id"])["artifact_id"]==result["artifact_id"]

from test_team_audit import h

@pytest.mark.parametrize("change,expected",[
    ("unrelated_title","MATCHED_ADVISORY"),
    ("unrelated_artifact_event","MATCHED_ADVISORY"),
    ("allowed_axioms","STALE_PLAN"),
    ("source_same_size","STALE_PLAN"),
    ("new_evidence","STALE_PLAN"),
    ("deleted_evidence","STALE_PLAN"),
    ("dependency_revision","STALE_PLAN"),
    ("key_changed","STALE_PLAN"),
])
def test_c04_commit_preflight_scoped_conflicts(hub,monkeypatch,change,expected):
    p=_problem(hub,"commit preflight")
    migration.migrate(hub.db)
    c=hub.propose_claim(problem_id=p,title="L",statement="True",formal_statement="theorem l : True",math_result_kind="PROOF_CANDIDATE",**as_(0))
    a=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="L",content="theorem l : True := trivial",**as_(0))
    ev,_=_add_signed_evidence(hub,p,c["claim_id"],a["artifact_id"],"l",created_at="2026-12-12T00:00:00+00:00")
    other=_problem(hub,"unrelated problem")
    advice=comp.composition_profile(hub,c["claim_id"],a["artifact_id"],{"destination_problem_id":p})
    parent=hub.propose_claim(problem_id=p,title="P",statement="True",formal_statement="theorem p : True",dependencies=[c["claim_id"]+"@1"],math_result_kind="PROOF_CANDIDATE",**as_(0))
    check={"plan_digest":advice["plan_digest"],"refs":[{"claim_id":c["claim_id"],"artifact_id":a["artifact_id"]}]}
    args=dict(problem_id=p,claim_id=parent["claim_id"],kind="lean_proof",title="P",content="import HubDep_"+a["content_hash"]+"\ntheorem p : True := trivial",composition_check=check,idempotency_key="preflight",**as_(0))
    original=comp.verify_commit_composition
    def changed(svc,conn,**kw):
        assert not conn.conn.in_transaction
        result=original(svc,conn,**kw)
        assert result["status"]=="MATCHED_ADVISORY"
        # A separate connection writes while the preflight is alive.
        # These are disposable fixture records, never production data.
        if change=="unrelated_artifact_event":
            svc.commit_result(problem_id=other,kind="note",title="other",content="independent research",**as_(1))
        elif change=="new_evidence":
            _add_signed_evidence(svc,p,c["claim_id"],a["artifact_id"],"l",created_at="2026-12-12T00:00:01+00:00")
        elif change=="key_changed":
            from math_hub.verifier import public_key_path
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives import serialization
            public_key_path(svc.db).write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        else:
            with svc.db.write_tx() as writer:
                if change=="unrelated_title":
                    writer.execute("UPDATE problems SET title='changed' WHERE problem_id=?",(p,))
                elif change=="allowed_axioms":
                    writer.execute("UPDATE problems SET allowed_axioms_json='[]' WHERE problem_id=?",(p,))
                elif change=="source_same_size":
                    writer.execute("UPDATE artifacts SET content=replace(content,'trivial','invalid') WHERE artifact_id=?",(a["artifact_id"],))
                elif change=="deleted_evidence":
                    writer.execute("DELETE FROM verification_evidence WHERE evidence_id=?",(ev,))
                elif change=="dependency_revision":
                    writer.execute("UPDATE claims SET version=2,content_hash=? WHERE claim_id=?",("a"*64,c["claim_id"]))
        return result
    monkeypatch.setattr(comp,"verify_commit_composition",changed)
    result=hub.commit_result(**args)
    assert result["composition_check"]["status"]==expected
    assert hub.read_artifact(result["artifact_id"])["artifact_id"]==result["artifact_id"]
    monkeypatch.setattr(comp,"verify_commit_composition",original)
    assert hub.commit_result(**args)==result

def test_m04_read_reauth_rejects_rotated_handle_and_releases_fence(h,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from math_hub import worker_identity as wi
    from math_hub.worker_handoff import force_handoff
    from math_hub.models import PermissionBoundaryError
    svc,ids,work,p=h
    migration.migrate(svc.db)
    entered,release=Event(),Event()
    original=graph.graph_view
    def delayed(*args,**kw):
        entered.set()
        assert release.wait(5)
        return original(*args,**kw)
    monkeypatch.setattr(graph,"graph_view",delayed)
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(work,0,"list_research_directions",problem_id=p,graph={})
        try:
            assert entered.wait(5)
            with wi.worker_operation(svc.db,ids[0],timeout=.25):pass
            # Disposable fixture only: no production credentials changed.
            replacement=force_handoff(svc.db,ids[0])
            assert replacement["researcher_id"]==ids[0]
        finally:release.set()
        with pytest.raises(PermissionBoundaryError):future.result(timeout=6)

def test_m04_commit_preflight_reauth_rejects_rotated_handle(h,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from math_hub import worker_identity as wi
    from math_hub.worker_handoff import force_handoff
    from math_hub.models import PermissionBoundaryError
    svc,ids,work,p=h
    migration.migrate(svc.db)
    entered,release=Event(),Event()
    original=comp.verify_commit_composition
    def delayed(*args,**kw):
        entered.set()
        assert release.wait(5)
        return original(*args,**kw)
    monkeypatch.setattr(comp,"verify_commit_composition",delayed)
    with ThreadPoolExecutor(1) as pool:
        future=pool.submit(work,0,"commit_result",idempotency_key="revoked",problem_id=p,kind="note",title="revoked",content="not committed",composition_check={"plan_digest":"0"*64,"refs":[{"claim_id":"missing","artifact_id":"missing"}]})
        try:
            assert entered.wait(5)
            with wi.worker_operation(svc.db,ids[0],timeout=.25):pass
            force_handoff(svc.db,ids[0])
        finally:release.set()
        with pytest.raises(PermissionBoundaryError):future.result(timeout=6)
    with svc.db.read_tx() as conn:
        assert not conn.execute("SELECT 1 FROM artifacts WHERE title='revoked'").fetchone()
