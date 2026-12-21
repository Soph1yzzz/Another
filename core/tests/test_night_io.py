import json
import sqlite3
from contextlib import contextmanager
from types import SimpleNamespace
import pytest
from math_hub import another, tx_observe as tx, wal_maintenance as wal
from math_hub.models import ConflictError, PermissionBoundaryError
from math_hub.mcp_server import dispatch_tool
from test_team_audit import h
from test_v38_scheduling import hub, as_


def test_receipt_boundaries(h, monkeypatch):
    svc, ids, work, p = h
    import math_hub.mcp_server as m
    monkeypatch.setattr(m, "_mode", lambda svc: True)
    key = "private-example"
    def lookup(i):
        return work(i,"get_research_identity",write_receipt_key=key)["write_receipt"]
    assert lookup(0)["status"] == "UNKNOWN"
    with pytest.raises(PermissionBoundaryError):
        dispatch_tool(svc,"get_research_identity",{"write_receipt_key":key},
                      actor_id="gpt",auth_token="gpt",session_id="test")
    with pytest.raises(ValueError):
        work(0,"get_research_identity",write_receipt_key=key,next_receipt_key="0"*64)
    for i in (0,2):
        result=work(i,"propose_claim",problem_id=p,title="Example",statement="A",idempotency_key=key)
        receipt=lookup(i)
        assert receipt["status"] == "COMMITTED"
        assert receipt["result"]["claim_id"] == result["claim_id"]
        assert key not in str(receipt) and "session_id" not in str(receipt)
        if i==0:
            assert lookup(2)["status"]=="UNKNOWN" and lookup(1)["status"]=="UNKNOWN"
    assert lookup(0)!=lookup(2)
    key="proof-key"
    proof=work(0,"commit_result",problem_id=p,kind="proof",title="Thirteen terms",content="example",idempotency_key=key)
    assert lookup(0)["result"]["artifact_id"]==proof["artifact_id"]
    assert lookup(2)["status"]=="UNKNOWN"
    assert work(0,"search_research_knowledge",query="thirteen",titles_only=True)["results"][0]["id"]==proof["artifact_id"]
    with pytest.raises(ValueError):
        work(0,"search_research_knowledge",query="thirteen",titles_only=True,scope={})


def test_race_revalidates_without_replay(hub,monkeypatch):
    p=hub.register_problem(title="True",original_statement="True",source_ref="test",
                           idempotency_key="p",**as_(0))["problem_id"]
    def new(**kw):
        return hub.propose_claim(problem_id=p,title="t",statement="x",**as_(0),**kw)
    first=new()["claim_id"]
    orig=hub._dependency_snapshot
    seen=[]
    def race(conn, cid, *args, **kw):
        seen.append(cid)
        answer=orig(conn,cid,*args,**kw)
        if cid is None:
            with hub.db.write_tx() as other:
                other.execute("UPDATE problems SET title='change' WHERE problem_id=?",(p,))
        return answer
    monkeypatch.setattr(hub,"_dependency_snapshot",race)
    val=new(dependencies=[first],idempotency_key="race")
    assert seen==[None,val["claim_id"]]
    assert new(dependencies=[first],idempotency_key="race")==val
    assert len(seen)==2
    with pytest.raises(ConflictError):
        new(dependencies=[val["claim_id"]],idempotency_key="race")
    assert len(hub.read_state(p)["claims"])==2
    assert len(hub.read_state(p,compact=False)["claims"])==2


def test_trace(tmp_path,monkeypatch):
    d=tmp_path/"data"
    d.mkdir()
    monkeypatch.setattr(tx,"_ROOT",tmp_path)
    monkeypatch.setattr(tx,"_LOG",d)
    def trace(ref):
        return tx.trace_dispatch({"another/call_ref":ref},"commit_result",d/"research_hub.db")
    with trace("not-a-ref"):
        assert tx._ref.get() is None
    with pytest.raises(RuntimeError),trace("deadbeef:7"):
        conn=sqlite3.connect(":memory:",factory=tx.Timed)
        conn._begin()
        conn.execute("BEGIN IMMEDIATE")
        conn.rollback()
        conn.close()
        raise RuntimeError("private")
    assert tx._ref.get() is None
    rows=[json.loads(l) for p in d.glob("*.jsonl") for l in p.read_text().splitlines()]
    assert len(rows)==3 and all(r["call_ref"]=="deadbeef:7" for r in rows)
    assert "private" not in str(rows)
    assert any(r.get("stage")=="dispatch_raised" for r in rows)


@pytest.mark.parametrize("size,expected",[(100,[13]),(4194304,[1])])
def test_bounded_wal_deferral(monkeypatch,tmp_path,size,expected):
    calls=[]
    it=iter(range(1,15))
    def wait(_):
        nonlocal tick
        tick=next(it)
        return tick==14
    tick=0
    monkeypatch.setattr(wal,"_checkpoint",lambda *_:calls.append(tick) or True)
    monkeypatch.setattr(wal,"_size",lambda _:size)
    wal._maintain(sqlite3.connect(":memory:"),tmp_path/"fake",SimpleNamespace(wait=wait),5,
                  SimpleNamespace(is_set=lambda:True))
    assert calls==expected

def test_prepared_hash_and_fast_path(hub,monkeypatch):
    from math_hub.db import canonical_json, sha256_text
    p=hub.register_problem(title="True",original_statement="True",source_ref="test",
                           idempotency_key="p",**as_(0))["problem_id"]
    root=hub.propose_claim(problem_id=p,title="a",statement="a",**as_(0))["claim_id"]
    orig=hub._dependency_snapshot
    calls=[]
    def spy(conn,cid,*args,**kw):
        calls.append((cid,conn.execute("PRAGMA query_only").fetchone()[0]))
        return orig(conn,cid,*args,**kw)
    monkeypatch.setattr(hub,"_dependency_snapshot",spy)
    args=dict(problem_id=p,title="dep",statement="x",dependencies=[root],**as_(0))
    val=hub.propose_claim(**args,idempotency_key="proof-test")
    assert calls==[(None,1)]
    request=dict(args,formal_statement="",assumptions=None,branch_id=None,
                 parent_claim_id=None,math_result_kind="UNDECIDED")
    del request["session_id"]
    with hub.db.read_tx() as c:
        row=c.execute("SELECT response_json FROM idempotency_keys WHERE idempotency_key='proof-test'").fetchone()
        assert json.loads(row[0])["request_hash"]==sha256_text(canonical_json(request))
        assert root in hub._dependency_snapshot(c,val["claim_id"],p)
