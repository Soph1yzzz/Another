"""Regression checks for Neon v3.6 audit findings."""
import json,sqlite3,time
from contextlib import closing
from http.client import IncompleteRead,BadStatusLine,HTTPException
from urllib.error import HTTPError
import pytest
from math_hub import formal_papers as fp, adversarial as audit, team
from math_hub.models import ConflictError
from test_team_audit import h,SOURCE,RATIONALE

REPO="formal-papers-2026"
SHA="a"*40

def catalog(tmp_path):
    p=tmp_path/"catalog.json"
    p.write_text(json.dumps({"built_at":"test","rows":[{"repo_name":REPO,"repo_subdir":"arxiv/example/","slug":"example","title":"Test","arxiv_id":"2601.00032"}]}))
    return p

def test_proposal_retry_explicit_and_implicit(h):
    svc,ids,work,old=h
    work(0,"next_research_problem")
    e=team.get_team_state(svc)["election"];eid=e["election_id"]
    i=ids.index(e["audit_actor"])
    def submit(c,r=RATIONALE):return work(i,"submit_topic_proposal",election_id=eid,mode="ADVERSARIAL_AUDIT",candidate=c,rationale=r)
    explicit={**SOURCE,"source_kind":"ORIGINAL_PAPER"}
    first=submit(explicit)
    p=next(x for x in first["proposals"] if x["mode"]=="ADVERSARIAL_AUDIT")
    work(ids.index(e["discovery_actor"]),"submit_topic_proposal",election_id=eid,mode="DISCOVERY",candidate={"problem_id":old},rationale=RATIONALE)
    for c in (explicit,SOURCE):
        again=submit(c);assert again["status"]=="VOTING"
        assert next(x for x in again["proposals"] if x["mode"]=="ADVERSARIAL_AUDIT")["proposal_id"]==p["proposal_id"]
    with pytest.raises(ConflictError,match="immutable"):submit({**SOURCE,"title":"Changed"})
    with pytest.raises(ConflictError,match="immutable"):submit(explicit,{**RATIONALE,"route":"Changed"})
    with svc.db.read_tx() as c:
        assert c.execute("SELECT count(*) FROM team_proposals WHERE election_id=? AND mode='ADVERSARIAL_AUDIT'",(eid,)).fetchone()[0]==1

@pytest.mark.parametrize("error",[IncompleteRead(b"partial",10),BadStatusLine("invalid status"),HTTPException("broken response")])
def test_http_exception_returns_catalog_releases_lease(tmp_path,monkeypatch,error):
    p=catalog(tmp_path)
    monkeypatch.setattr(fp,"_fetch_ref",lambda *args:(SHA,"tag",0))
    assert fp._pin(REPO,p)==SHA
    with closing(sqlite3.connect(tmp_path/"formal_papers_pins.sqlite")) as c,c:c.execute("UPDATE pins SET fetched=0")
    def fail(*args):raise error
    monkeypatch.setattr(fp,"_fetch_ref",fail)
    row=fp.search("id:example",path=p)["results"][0]
    assert row["pin_status"].startswith("PIN_UNAVAILABLE") and "repository_commit" not in row
    with closing(sqlite3.connect(tmp_path/"formal_papers_pins.sqlite")) as c:
        lease,until,retry=c.execute("SELECT lease,lease_until,retry FROM pins").fetchone()
        assert lease is None and until==0 and retry>time.time()
    assert fp.search("id:example",path=p)["results"][0]["pin_status"].startswith("PIN_BACKOFF")

@pytest.mark.parametrize("status",[403,429])
def test_headerless_rate_limit(tmp_path,monkeypatch,status):
    p=catalog(tmp_path)
    class Opener:
        def open(self,*args,**kwargs):raise HTTPError("https://api.github.com",status,"limited",None,None)
    monkeypatch.setattr(fp,"build_opener",lambda *args:Opener())
    assert fp.search("id:example",path=p)["results"][0]["pin_status"].startswith("PIN_RATE_LIMITED")
    with closing(sqlite3.connect(tmp_path/"formal_papers_pins.sqlite")) as c:
        assert c.execute("SELECT blocked FROM quota").fetchone()[0]>time.time()
        assert c.execute("SELECT lease,lease_until FROM pins").fetchone()==(None,0)

def test_connection_close_and_warm_read_no_ddl(tmp_path,monkeypatch):
    p=catalog(tmp_path); original=sqlite3.connect; opened=[]; sql=[]
    class Tracking(sqlite3.Connection):
        def close(self):
            self.closed=True;super().close()
    def connect(*args,**kwargs):
        c=original(*args,**kwargs,factory=Tracking);c.closed=False
        c.set_trace_callback(sql.append);opened.append(c);return c
    monkeypatch.setattr(fp.sqlite3,"connect",connect)
    monkeypatch.setattr(fp,"_fetch_ref",lambda *args:(SHA,"tag",0))
    assert fp._pin(REPO,p)==SHA
    assert all(c.closed for c in opened)
    sql.clear()
    assert fp._pin(REPO,p)==SHA
    assert all(c.closed for c in opened)
    assert not any(q.strip().upper().startswith(("CREATE","INSERT","UPDATE","DELETE","BEGIN","COMMIT")) for q in sql),sql

def test_rollback_on_reservation_failure(tmp_path,monkeypatch):
    p=catalog(tmp_path);db=tmp_path/"formal_papers_pins.sqlite"
    monkeypatch.setattr(fp,"_fetch_ref",lambda *args:(SHA,"tag",0))
    with fp._pin_connection(db) as c:fp._ensure_pin_schema(c)
    with closing(sqlite3.connect(db)) as c,c:
        c.execute("CREATE TRIGGER reject_lease BEFORE UPDATE OF lease ON pins BEGIN SELECT RAISE(ABORT,'forced failure'); END")
    assert fp.search("id:example",path=p)["results"][0]["pin_status"].startswith("PIN_UNAVAILABLE")
    with closing(sqlite3.connect(db)) as c,c:
        assert c.execute("SELECT count(*) FROM requests").fetchone()[0]==0
        assert c.execute("SELECT count(*) FROM pins").fetchone()[0]==0
        c.execute("DROP TRIGGER reject_lease")
    assert fp._pin(REPO,p)==SHA

def test_v36_cache_upgrade_preserves_quota_and_pin(tmp_path,monkeypatch):
    p=catalog(tmp_path);db=tmp_path/"formal_papers_pins.sqlite"
    with closing(sqlite3.connect(db)) as c,c:
        c.executescript("CREATE TABLE pins(repo TEXT PRIMARY KEY,sha TEXT,etag TEXT,fetched REAL NOT NULL DEFAULT 0,lease TEXT,lease_until REAL NOT NULL DEFAULT 0,retry REAL NOT NULL DEFAULT 0);CREATE TABLE requests(at REAL NOT NULL);CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1),blocked REAL NOT NULL);")
        c.execute("INSERT INTO pins(repo,sha,etag,fetched) VALUES(?,?,?,?)",(REPO,SHA,"tag",time.time()))
        c.execute("INSERT INTO quota VALUES(1,?)",(time.time()+60,))
        c.execute("INSERT INTO requests VALUES(?)",(time.time(),))
    def unexpected(*args):raise AssertionError("Warm cache must not fetch")
    monkeypatch.setattr(fp,"_fetch_ref",unexpected)
    assert fp._pin(REPO,p)==SHA
    with closing(sqlite3.connect(db)) as c:
        assert c.execute("PRAGMA user_version").fetchone()[0]==1
        assert c.execute("SELECT count(*) FROM requests").fetchone()[0]==1
        assert c.execute("SELECT blocked FROM quota").fetchone()[0]>time.time()

@pytest.mark.parametrize("host",["www.github.com","api.github.com","foo.github.com","github.com.","WWW.GITHUB.COM."])
def test_formal_url_subdomain_and_fqdn(host):
    url="https://"+host+"/google-deepmind/formal-papers-2026/tree/main/arxiv/example/"
    assert audit.is_formal_source(url)
    for extra in ({},{"source_kind":"ORIGINAL_PAPER"}):
        with pytest.raises(ValueError,match="not an original"):audit.validate_target({**SOURCE,"source_url":url,**extra})
    assert not audit.is_formal_source("https://github.com.example.org/google-deepmind/formal-papers-2026/")
