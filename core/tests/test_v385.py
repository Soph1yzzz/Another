import pytest
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.models import NotFoundError, PermissionBoundaryError
from math_hub.mcp_server import tool_catalog, dispatch_tool
@pytest.fixture
def hub(tmp_path,monkeypatch):
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    monkeypatch.delenv("MATH_HUB_TEAM_MODE",raising=False)
    monkeypatch.delenv("MATH_HUB_REQUIRE_WORKER",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"test.db"),verifier_secret=b"test")
    for a in ["gpt","neon"]:
        svc.register_actor(actor_id=a,display_name=a,role="AI",auth_token=a)
    def call(n,**kw):
        return dispatch_tool(svc,n,kw,actor_id="gpt",auth_token="gpt",session_id="s")
    p=call("register_problem",title="A",original_statement="A problem",source_ref="https://example.org/a",idempotency_key="a")["problem_id"]
    return svc,call,p

def test_missing_problem_references(hub):
    svc,call,p=hub
    with pytest.raises(NotFoundError):
        call("add_literature",problem_id="missing",citation="t",url="https://example.org",reference_section="s",relation_to_problem="r",checked_scope="c")
    with pytest.raises(NotFoundError):
        call("commit_result",problem_id="missing",kind="note",title="T",content="C")
    for k in ("branch_id","parent_claim_id"):
        with pytest.raises(NotFoundError):
            call("propose_claim",problem_id=p,title="T",statement="S",**{k:"missing"})

def test_schema_contract(hub):
    svc,call,p=hub
    schemas={t["name"]:t["inputSchema"] for t in tool_catalog()}
    assert len(schemas)==83
    assert schemas["read_changes"]["properties"]["limit"]["maximum"]==500
    assert schemas["record_discovery_survey"]["properties"]["selected_index"]["maximum"]==7
    assert schemas["propose_claim"]["properties"]["math_result_kind"]["enum"]
    assert all(s["additionalProperties"] is False for s in schemas.values())
    with pytest.raises(TypeError,match="Unexpected"):
        call("list_problems",unrecognized=True)
    assert call("get_hub_capabilities")["hub_version"]=="3.9.2"

def test_skill_unique_active(hub):
    svc,call,p=hub
    for v in (1,2,3):
        assert call("propose_skill_change",name="skill",purpose="purpose",definition_text=str(v))["version"]==v
        call("activate_skill_version",name="skill",version=v,evaluation_notes="verified")
        with svc.db.read_tx() as c:
            assert [r[0] for r in c.execute("SELECT version FROM skill_versions WHERE status='ACTIVE'")]==[v]
    call("rollback_skill",name="skill",target_version=1,reason="regression")
    with svc.db.read_tx() as c:
        assert [r[0] for r in c.execute("SELECT version FROM skill_versions WHERE status='ACTIVE'")]==[1]

@pytest.mark.parametrize("provider,raw",[("ARXIV",b"<invalid>"),("ARXIV",b"<wrong/>"),("CROSSREF",b"not json"),("CROSSREF",b'{"message":{"items":5}}')])
def test_malformed_catalog(hub,monkeypatch,provider,raw):
    import urllib.request
    svc,call,p=hub
    class Response:
        def __enter__(self): return self
        def __exit__(self,*a): pass
        def read(self,n): return raw
    class Opener:
        def open(self,*a,**kw): return Response()
    monkeypatch.setattr(urllib.request,"build_opener",lambda *a:Opener())
    with pytest.raises(ValueError,match="Malformed"):
        call("search_literature_catalog",provider=provider,query="example")

def test_stalled_conflict(hub):
    from math_hub import research_cycle as r
    from math_hub.models import ConflictError
    svc,call,p=hub
    cid=call("propose_claim",problem_id=p,title="test",statement="test")["claim_id"]
    aid=call("commit_result",problem_id=p,claim_id=cid,kind="note",title="test",content="test")["artifact_id"]
    t=dict(claim_id=cid,artifact_id=aid)
    h=r.get_lane_target(svc,**t)["target_hash"]
    svc.register_actor(actor_id="gpt2",display_name="GPT2",role="AI",auth_token="gpt2")
    for actor,verdict in [("neon","STALLED"),("gpt2","MISALIGNED")]:
        rv=r.record_lane_review(svc,**t,expected_target_hash=h,verdict=verdict,checks={k:"checked" for k in r.CHECKS},actor_id=actor,session_id="test")
        if verdict=="STALLED": stalled=rv["review_id"]
    with pytest.raises(ConflictError,match="Conflicting"):
        r.archive_research(svc,**t,expected_target_hash=h,review_id=stalled,disposition="STALLED",actor_id="gpt",session_id="test")

def test_read_changes_limit(hub):
    svc,call,p=hub
    for i in range(505):
        with svc.db.write_tx() as c:
            svc.db.record_event(c,problem_id=p,entity_type="test",entity_id=str(i),event_type="TEST",payload={},actor_id="gpt",session_id="test")
    assert len(call("read_changes",problem_id=p,limit=-1)["events"])==1
    assert len(call("read_changes",problem_id=p,limit=0)["events"])==1
    assert len(call("read_changes",problem_id=p,limit=1000000)["events"])==500

def test_literature_cache_permission_race(tmp_path,monkeypatch):
    import json
    from types import SimpleNamespace
    from math_hub import literature_text as lt
    monkeypatch.setattr(lt,"__file__",str(tmp_path/"src"/"math_hub"/"literature_text.py"))
    tool=tmp_path/"data"/"research-tools"/("Scripts/python.exe" if lt.os.name=="nt" else "bin/python")
    tool.parent.mkdir(parents=True);tool.touch()
    obj={"source_url":"https://arxiv.org/pdf/2401.12345","text":"Extracted source"}
    monkeypatch.setattr(lt.subprocess,"run",lambda *a,**kw:SimpleNamespace(stdout=json.dumps(obj).encode()))
    calls=[]
    def denied(*a):
        calls.append(a)
        raise PermissionError("cache locked")
    monkeypatch.setattr(lt.os,"replace",denied)
    monkeypatch.setattr(lt.time,"sleep",lambda n:None)
    assert lt.read_literature_text(obj["source_url"])["text"]=="Extracted source"
    assert len(calls)==5

def test_trusted_cache_shared_and_cycle_safe(monkeypatch):
    import sqlite3
    from types import SimpleNamespace
    from math_hub import finalization as f
    c=sqlite3.connect(':memory:'); c.row_factory=sqlite3.Row
    c.execute('CREATE TABLE claims (claim_id, problem_id, formal_status, version)')
    c.execute('CREATE TABLE verification_evidence (claim_id, claim_version, artifact_id, policy_version, unauthorized_axioms_json, toolchain_version, created_at)')
    for name in ('a','b','shared'):
        c.execute('INSERT INTO claims VALUES (?,?,?,?)',(name,'p','FORMAL_VERIFIED',1))
        c.execute('INSERT INTO verification_evidence VALUES (?,?,?,?,?,?,?)',(name,1,'artifact',4,'[]','trusted','now'))
    deps={'a':['shared'],'b':['shared'],'shared':[]}; checked=[]
    def evidence(e,conn,*,budget=None):
        checked.append(e['claim_id']); return {'effective_verdict':'FORMAL_VERIFIED'}
    svc=SimpleNamespace(_dependency_snapshot=lambda conn,name,p,*,budget=None:deps[name],_format_evidence=evidence)
    monkeypatch.setattr(f,'current_profile',lambda profile:True)
    cache={}
    assert f._trusted(svc,c,'a',cache=cache) and f._trusted(svc,c,'b',cache=cache)
    assert checked.count('shared')==1
    deps['shared']=['a']
    assert not f._trusted(svc,c,'a',cache={})
    c.close()
