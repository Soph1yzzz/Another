"""Untrusted public corpus, never a trusted Lean import or truth verdict."""
import hashlib
import json
import re
import os
import tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import HTTPError
from http.client import HTTPException
from contextlib import closing, contextmanager
import sqlite3, time, threading, uuid
from collections import OrderedDict

BASE="https://google-deepmind.github.io/formal-papers/data/"
ROOT=Path(__file__).resolve().parents[2]
CACHE=ROOT/"data"/"formal_papers_catalog.json"
REPO=re.compile(r"formal-papers-(?:pre1500|[0-9]{4}s?)")
WORK=re.compile(r"(?:[A-Za-z0-9_-]+/)?(?:arxiv|journals|books|other)/[A-Za-z0-9_.-]+/")

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def download(url,maximum=4*1024*1024):
    with build_opener(ProxyHandler({}),NoRedirect()).open(Request(url,headers={"User-Agent":"AnotherResearchHub/3.7","Accept":"application/json"}),timeout=20) as r:
        raw=r.read(maximum+1)
    if len(raw)>maximum:raise ValueError("External corpus response exceeds limit")
    return raw

def valid(row):
    return isinstance(row,dict) and isinstance(row.get("repo_name"),str) and REPO.fullmatch(row["repo_name"]) and isinstance(row.get("repo_subdir"),str) and WORK.fullmatch(row["repo_subdir"]) and all(x not in (".","..") for x in row["repo_subdir"].split("/")) and isinstance(row.get("slug"),str) and isinstance(row.get("title"),str)

def refresh(path=CACHE):
    raw=download(BASE+"manifest.json")
    meta=json.loads(raw)
    n=meta["buckets"]["catalog_shards"]
    if type(n)!=int or not 1<=n<=64:raise ValueError("Unsupported catalog shard count")
    with ThreadPoolExecutor(max_workers=4) as pool:
        shards=list(pool.map(lambda i:download(BASE+"catalog/c_"+str(i)+".json"),range(n)))
    if download(BASE+"manifest.json")!=raw:raise ValueError("Catalog changed during snapshot, retry")
    rows=[]
    for shard in shards:
        items=json.loads(shard)
        if not isinstance(items,list) or not all(valid(r) for r in items):raise ValueError("Invalid catalog row")
        rows.extend(items)
    if len(rows)!=meta["paper_count"] or len({r["slug"] for r in rows})!=len(rows):raise ValueError("Incomplete or duplicate catalog")
    data={"manifest_sha256":hashlib.sha256(raw).hexdigest(),"built_at":meta["built_at"],"shard_sha256":[hashlib.sha256(s).hexdigest() for s in shards],"rows":rows}
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False,mode="w",encoding="utf-8") as f:
        json.dump(data,f,ensure_ascii=False,separators=(",",":"));tmp=f.name
    try:os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
    return {"papers":len(rows),"built_at":meta["built_at"],"manifest_sha256":data["manifest_sha256"]}

# Catalog is an untrusted discovery snapshot. Cache only validated rows and its own digest.
_snapshots=OrderedDict()
_snapshot_lock=threading.Lock()
def _signature(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def _snapshot(path):
    path=Path(path).resolve()
    with _snapshot_lock:
        with path.open("rb") as f:
            sig=_signature(os.fstat(f.fileno()))
            old=_snapshots.get(path)
            if old and old[0]==sig:
                _snapshots.move_to_end(path)
                return old[1]
            raw=f.read(64*1024*1024+1)
            if _signature(os.fstat(f.fileno()))!=sig:raise ValueError("Catalog changed during read")
        if len(raw)>64*1024*1024:raise ValueError("Catalog exceeds size limit")
        data=json.loads(raw)
        if not isinstance(data["rows"],list) or not all(valid(r) for r in data["rows"]):raise ValueError("Invalid catalog row")
        result=(data["built_at"],hashlib.sha256(raw).hexdigest(),tuple(sorted(data["rows"],key=lambda r:r["slug"])))
        _snapshots[path]=(sig,result)
        _snapshots.move_to_end(path)
        while len(_snapshots)>4:_snapshots.popitem(last=False)
        return result

PIN_TTL=600
PIN_BUDGET=45
PIN_WINDOW=3600
PIN_LEASE=60
SHA=re.compile(r"[0-9a-f]{40}")
ARXIV=re.compile(r"(?:[0-9]{4}[.][0-9]{4,5}|[a-zA-Z.-]+/[0-9]{7})")
class PinError(ValueError):pass

def _fetch_ref(repo,etag):
    headers={"User-Agent":"AnotherResearchHub/3.7","Accept":"application/vnd.github+json"}
    if etag:headers["If-None-Match"]=etag
    req=Request("https://api.github.com/repos/google-deepmind/"+repo+"/git/ref/heads/main",headers=headers)
    try:
        with build_opener(ProxyHandler({}),NoRedirect()).open(req,timeout=20) as r:
            raw=r.read(16385)
            if len(raw)>16384:raise PinError("Ref response too large")
            obj=json.loads(raw)
            if not isinstance(obj,dict) or obj.get("ref")!="refs/heads/main" or not isinstance(obj.get("object"),dict) or obj["object"].get("type")!="commit":raise PinError("Invalid ref")
            return obj["object"]["sha"],r.headers.get("ETag"),0
    except HTTPError as e:
        if e.code==304:return "NOT_MODIFIED",etag,0
        if e.code in (403,429):
            now=time.time()
            headers=e.headers or {}
            try:retry=float(headers.get("Retry-After","0"))
            except (ValueError,TypeError):retry=0
            try:reset=float(headers.get("X-RateLimit-Reset","0"))
            except (ValueError,TypeError):reset=0
            return None,None,min(now+3600,max(now+60,now+retry,reset))
        raise

@contextmanager
def _pin_connection(db):
    # sqlite3.Connection.__exit__ does not close the handle.
    with closing(sqlite3.connect(db,timeout=5,isolation_level=None)) as c:
        yield c

@contextmanager
def _pin_transaction(c):
    # Connection context rolls back on exceptions, including unexpected errors.
    with c:
        c.execute("BEGIN IMMEDIATE")
        yield c

def _ensure_pin_schema(c):
    version=c.execute("PRAGMA user_version").fetchone()[0]
    if version==1:return
    if version!=0:raise PinError("Unsupported pin cache schema")
    with _pin_transaction(c):
        # Recheck after obtaining the writer lock. Also upgrades the v3.6 cache in place.
        version=c.execute("PRAGMA user_version").fetchone()[0]
        if version==1:return
        if version!=0:raise PinError("Unsupported pin cache schema")
        c.execute("CREATE TABLE IF NOT EXISTS pins(repo TEXT PRIMARY KEY,sha TEXT,etag TEXT,fetched REAL NOT NULL DEFAULT 0,lease TEXT,lease_until REAL NOT NULL DEFAULT 0,retry REAL NOT NULL DEFAULT 0)")
        c.execute("CREATE TABLE IF NOT EXISTS requests(at REAL NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS quota(id INTEGER PRIMARY KEY CHECK(id=1),blocked REAL NOT NULL)")
        c.execute("INSERT OR IGNORE INTO quota VALUES(1,0)")
        c.execute("PRAGMA user_version=1")

def _fresh(sha,fetched,now):
    return isinstance(sha,str) and SHA.fullmatch(sha) and 0<=now-fetched<PIN_TTL

def _pin(repo,path):
    if not REPO.fullmatch(repo):raise PinError("Invalid repository")
    db=Path(path).parent/"formal_papers_pins.sqlite"
    token=uuid.uuid4().hex
    # Separate shared SQLite DB: reservations finish before network I/O.
    with _pin_connection(db) as c:
        _ensure_pin_schema(c)
        # Warm reads need no writer lock, DDL, or reservation.
        row=c.execute("SELECT sha,fetched FROM pins WHERE repo=?",(repo,)).fetchone()
        if row and _fresh(*row,time.time()):return row[0]
        with _pin_transaction(c):
            now=time.time()
            c.execute("INSERT OR IGNORE INTO pins(repo) VALUES(?)",(repo,))
            sha,etag,fetched,lease,until,retry=c.execute("SELECT sha,etag,fetched,lease,lease_until,retry FROM pins WHERE repo=?",(repo,)).fetchone()
            if _fresh(sha,fetched,now):return sha
            if until>now:raise PinError("PIN_PENDING; concurrent refresh")
            if retry>now:raise PinError("PIN_BACKOFF; retry later")
            if c.execute("SELECT blocked FROM quota WHERE id=1").fetchone()[0]>now:raise PinError("PIN_RATE_LIMITED; retry later")
            c.execute("DELETE FROM requests WHERE at<?",(now-PIN_WINDOW,))
            if c.execute("SELECT count(*) FROM requests").fetchone()[0]>=PIN_BUDGET:raise PinError("PIN_RATE_LIMITED; shared request budget")
            c.execute("INSERT INTO requests VALUES(?)",(now,))
            c.execute("UPDATE pins SET lease=?,lease_until=? WHERE repo=?",(token,now+PIN_LEASE,repo))
    blocked=0
    try:
        newsha,newetag,blocked=_fetch_ref(repo,etag if isinstance(sha,str) and SHA.fullmatch(sha) else None)
        if blocked:raise PinError("PIN_RATE_LIMITED; upstream backoff")
        if newsha=="NOT_MODIFIED":
            if not etag:raise PinError("Unexpected 304 without validator")
            newsha=sha
        if not isinstance(newsha,str) or not SHA.fullmatch(newsha):raise PinError("Invalid commit")
    except (OSError,HTTPException,ValueError,KeyError,TypeError) as e:
        with _pin_connection(db) as c, _pin_transaction(c):
            if blocked:c.execute("UPDATE quota SET blocked=max(blocked,?) WHERE id=1",(blocked,))
            c.execute("UPDATE pins SET lease=NULL,lease_until=0,retry=? WHERE repo=? AND lease=?",(time.time()+30,repo,token))
        raise PinError(str(e)) from e
    with _pin_connection(db) as c, _pin_transaction(c):
        cur=c.execute("UPDATE pins SET sha=?,etag=?,fetched=?,lease=NULL,lease_until=0,retry=0 WHERE repo=? AND lease=?",(newsha,newetag,time.time(),repo,token))
        if cur.rowcount!=1:raise PinError("PIN_PENDING; refresh reservation expired")
    return newsha

def _field(r,k):
    value=r.get(k)
    return "" if value is None else str(value)

def search(query,limit=5,offset=0,path=CACHE):
    if type(limit)!=int or not 1<=limit<=10 or type(offset)!=int or not 0<=offset<=100000:raise ValueError("Invalid pagination")
    if not path.exists():raise ValueError("Formal Papers catalog not installed; operator refresh required")
    built_at,digest,catalog=_snapshot(path)
    terms=query.casefold().split()
    if any(t in ("id:","category:") for t in terms):raise ValueError("Empty catalog filter")
    def matches(r):
        for t in terms:
            if t=="flag:disproof":
                if r.get("is_disproof")!=1:return False
            elif t=="flag:errata":
                if r.get("has_errata")!=1:return False
            elif t=="flag:megatheorem":
                if not isinstance(r.get("megatheorem_count"),int) or r["megatheorem_count"]<=0:return False
            elif t.startswith("id:"):
                if t[3:] not in (_field(r,"arxiv_id").casefold(),r["slug"].casefold()):return False
            elif t.startswith("category:"):
                if not _field(r,"primary_category").casefold().startswith(t[9:]):return False
            elif t!="all" and t not in " ".join(_field(r,k) for k in ("title","authors","arxiv_id","slug","primary_category","year")).casefold():return False
        return True
    rows=[r for r in catalog if matches(r)]
    # Stable catalog ordering, not a ranking of truth or significance.
    out=[]
    keys=("slug","arxiv_id","year","title","primary_category","license_name","theorem_count","axiom_tier","megatheorem_count","has_errata","is_disproof","errata_count","review_verdict")
    for r in rows[offset:offset+limit]:
        x={k:r.get(k) for k in keys}
        repo=r["repo_name"];work=r["repo_subdir"]
        x["catalog_url"]="https://github.com/google-deepmind/"+repo+"/tree/main/"+work
        if ARXIV.fullmatch(_field(r,"arxiv_id")):x["original_url"]="https://arxiv.org/abs/"+r["arxiv_id"]
        if len(rows)==1 and any(t.startswith("id:") for t in terms):
            # Resolve current repository revision on exact lookup; never pretend catalog version equals paper version.
            try:
                sha=_pin(repo,path)
                base="https://raw.githubusercontent.com/google-deepmind/"+repo+"/"+sha+"/"+work
                x.update(repository_commit=sha,metadata_url=base+"formalization.yaml",notes_url=base+"README.md")
            except (OSError,HTTPException,ValueError,KeyError,TypeError,sqlite3.Error) as e:x["pin_status"]=str(e) if isinstance(e,PinError) and str(e).startswith("PIN_") else "PIN_UNAVAILABLE; retry exact lookup"
        out.append(x)
    return {"provider":"FORMAL_PAPERS","query":query,"catalog_built_at":built_at,"catalog_sha256":digest,"matches":len(rows),"next_offset":offset+limit if offset+limit<len(rows) else None,"results":out,"notice":"UNTRUSTED discovery leads only. Flags are AI formalization metadata, not original-paper errors or verified refutations. Exact id lookup resolves a repository commit (shared 10-minute freshness window); read pinned metadata and notes, then independently verify the exact original version. Never import PaperLib into the trusted verifier or assume its axioms. No automatic problem registration or certification."}

if __name__=="__main__":print(json.dumps(refresh()))
