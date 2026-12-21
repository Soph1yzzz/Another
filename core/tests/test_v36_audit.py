import json,sqlite3,threading,time
import pytest
from math_hub import formal_papers as fp,adversarial as audit
from math_hub.discovery import FIELDS

def test_snapshot_and_old_arxiv(tmp_path, monkeypatch):
    path=tmp_path/"catalog.json"
    row={"repo_name":"formal-papers-2026","repo_subdir":"arxiv/example/","slug":"legacy","title":"Test","arxiv_id":"math/0512416","authors":None}
    path.write_text(json.dumps({"built_at":"x","rows":[row]}))
    monkeypatch.setattr(fp,"_fetch_ref",lambda r,e:("a"*40,"tag",0))
    a=fp.search("all",path=path)
    assert fp.search("none",path=path)["matches"]==0
    assert fp.search("id:math/0512416",path=path)["results"][0]["original_url"]=="https://arxiv.org/abs/math/0512416"
    with pytest.raises(ValueError):fp.search("id:",path=path)
    row["title"]="New"
    new=tmp_path/"new.json";new.write_text(json.dumps({"built_at":"y","rows":[row]}));new.replace(path)
    b=fp.search("all",path=path)
    assert a["catalog_sha256"]!=b["catalog_sha256"] and b["results"][0]["title"]=="New"

def test_shared_pin_singleflight_and_conditional(tmp_path,monkeypatch):
    path=tmp_path/"catalog.json"; repo="formal-papers-2026"
    calls=[];started=threading.Event();release=threading.Event()
    def fetch(r,e):
        calls.append(e);started.set();assert release.wait(5);return ("a"*40,"tag",0)
    monkeypatch.setattr(fp,"_fetch_ref",fetch)
    result=[]
    t=threading.Thread(target=lambda:result.append(fp._pin(repo,path)));t.start()
    assert started.wait(5)
    try:
        with pytest.raises(fp.PinError,match="PIN_PENDING"):fp._pin(repo,path)
    finally:release.set();t.join(5)
    assert result==["a"*40] and fp._pin(repo,path)=="a"*40 and calls==[None]
    with sqlite3.connect(tmp_path/"formal_papers_pins.sqlite") as c:c.execute("UPDATE pins SET fetched=0")
    monkeypatch.setattr(fp,"_fetch_ref",lambda r,e:("NOT_MODIFIED",e,0) if e=="tag" else ("bad",None,0))
    assert fp._pin(repo,path)=="a"*40

def test_global_backoff_and_stale_rejected(tmp_path,monkeypatch):
    path=tmp_path/"catalog.json";repo="formal-papers-2026"
    monkeypatch.setattr(fp,"_fetch_ref",lambda r,e:("b"*40,"tag",0))
    assert fp._pin(repo,path)=="b"*40
    with sqlite3.connect(tmp_path/"formal_papers_pins.sqlite") as c:c.execute("UPDATE pins SET fetched=0")
    monkeypatch.setattr(fp,"_fetch_ref",lambda r,e:(None,None,time.time()+120))
    with pytest.raises(fp.PinError,match="RATE_LIMITED"):fp._pin(repo,path)
    with pytest.raises(fp.PinError,match="RATE_LIMITED"):fp._pin("formal-papers-2025",path)
    with pytest.raises(fp.PinError):fp._pin(repo,path)

def test_scope_is_explicit_and_legacy_hash_unchanged():
    base=dict(title="T",statement="True",source_url="https://arxiv.org/abs/2601.00032v1",source_version="v1",locator="Theorem 1",proof_text="Proof",scope="Exact theorem",assumptions=[],field=next(iter(FIELDS)))
    assert audit.validate_target(base)==base and "source_kind" not in base
    assert audit.validate_target({**base,"source_kind":"ORIGINAL_PAPER"})==base
    sha="a"*40
    url="https://raw.githubusercontent.com/google-deepmind/formal-papers-2026/"+sha+"/arxiv/example/Papers/Proof.lean"
    wrong={**base,"source_url":url,"source_version":sha}
    with pytest.raises(ValueError,match="not an original"):audit.validate_target(wrong)
    good={**wrong,"source_kind":"AI_FORMALIZATION"}
    assert audit.validate_target(good)==good
    assert audit.source_kind(wrong)=="AI_FORMALIZATION"
    for u in [url.replace(sha,"main"),url.replace("Papers/Proof.lean","README.md"),url.replace("raw.githubusercontent.com","github.com")]:
        with pytest.raises(ValueError):audit.validate_target({**good,"source_url":u})
    with pytest.raises(ValueError):audit.validate_target({**good,"source_version":"v1"})

def test_request_budget_and_bad_commit(tmp_path,monkeypatch):
    path=tmp_path/"catalog.json"
    monkeypatch.setattr(fp,"PIN_BUDGET",2)
    calls=[]
    def fetch(r,e):
        calls.append(r)
        return ("BAD",None,0)
    monkeypatch.setattr(fp,"_fetch_ref",fetch)
    for repo in ("formal-papers-2024","formal-papers-2025"):
        with pytest.raises(fp.PinError,match="Invalid commit"):fp._pin(repo,path)
    with pytest.raises(fp.PinError,match="shared request budget"):fp._pin("formal-papers-2026",path)
    assert len(calls)==2

from test_team_audit import h, SOURCE, RATIONALE, as_
from math_hub import team,finalization
from math_hub.models import ConflictError

def test_formalization_route_has_no_original_dependency_queue(h,monkeypatch):
    svc,ids,work,old=h
    work(0,"next_research_problem")
    e=team.get_team_state(svc)["election"];eid=e["election_id"]
    sha="b"*40
    url="https://raw.githubusercontent.com/google-deepmind/formal-papers-2026/"+sha+"/arxiv/example/Papers/Proof.lean"
    src={**SOURCE,"source_url":url,"source_version":sha,"source_kind":"AI_FORMALIZATION"}
    work(ids.index(e["discovery_actor"]),"submit_topic_proposal",election_id=eid,mode="DISCOVERY",candidate={"problem_id":old},rationale=RATIONALE)
    e=work(ids.index(e["audit_actor"]),"submit_topic_proposal",election_id=eid,mode="ADVERSARIAL_AUDIT",candidate=src,rationale=RATIONALE)
    winner=next(p["proposal_id"] for p in e["proposals"] if p["mode"]=="ADVERSARIAL_AUDIT")
    work(0,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="important")
    p=work(1,"cast_topic_vote",election_id=eid,proposal_id=winner,rationale="important")["problem_id"]
    target=work(0,"get_audit_target",problem_id=p)
    assert target["source"]["source_kind"]=="AI_FORMALIZATION"
    lit=svc.add_literature(problem_id=old,citation="Original",url=SOURCE["source_url"],reference_section="Theorem 1",relation_to_problem="Dependency",checked_scope="Test",**as_(ids[0]))
    with pytest.raises(ConflictError,match="AI formalization"):
        work(0,"record_audit_dependency",target_hash=target["target_hash"],problem_id=old,lit_id=lit["lit_id"],relation="Incorrect scope")
    # Exercise enqueue at the post-certification boundary, without pretending to have a real Lean proof.
    monkeypatch.setattr(finalization,"_attempt",lambda *args:(None,{"problem_id":p},{"adversarial_audit":{**target,"finding":{"classification":"THEOREM_COUNTEREXAMPLE"}}},None,None,None))
    with svc.db.write_tx() as c:
        audit.enqueue(svc,c,"test",{"status":"FORMALLY_CERTIFIED"})
        assert c.execute("SELECT count(*) FROM deferred_revalidation").fetchone()[0]==0
