"""Local file -> existing authenticated MCP dispatch. No server-side file reads.

Local operator only: exact allowlisted, existing migrated DB; no automatic initialization.
The transport-independent function also supports synthetic test callbacks.
"""
import argparse
import codecs
import getpass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import secrets
import sys
import uuid
import hmac
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub import worker_identity, v4_migration
from math_hub.models import PermissionBoundaryError
from math_hub.mcp_server import dispatch_tool

from math_hub.certificate_bundle import MAX_BUNDLE_BYTES, MAX_SHARDS, MAX_SHARD_BYTES


def _parts(stream):
    decoder=codecs.getincrementaldecoder("utf-8")("strict")
    while True:
        raw=stream.read(MAX_SHARD_BYTES-4)
        if not raw:
            break
        part=decoder.decode(raw,final=False)
        if part:
            yield part
    tail=decoder.decode(b"",final=True)
    if tail:
        yield tail


def _scan(stream):
    h=hashlib.sha256()
    total=0
    parts=[]
    for part in _parts(stream):
        raw=part.encode("utf-8")
        total+=len(raw)
        parts.append((len(raw),hashlib.sha256(raw).hexdigest()))
        if total>MAX_BUNDLE_BYTES or len(parts)>MAX_SHARDS:
            raise ValueError("Bundle limit exceeded")
        h.update(raw)
    if not total:
        raise ValueError("Empty bundle")
    return h.hexdigest(),total,parts


def import_bundle(call, stream, *, problem_id, claim_id, claim_version, expected_sha256):
    """call(name,args) must use existing authenticated MCP worker session.

    A partial run can leave immutable notes; retry identical input with stable
    keys. Never writes a manifest until every byte and the aggregate match.
    """
    stream.seek(0)
    digest,total,parts=_scan(stream)
    count=len(parts)
    if digest!=expected_sha256:
        raise ValueError("Local file SHA-256 differs from expected")
    stream.seek(0)
    prefix=hashlib.sha256(json.dumps([problem_id,claim_id,claim_version,digest],separators=(",",":")).encode()).hexdigest()
    def commit(body,key,title):
        r=call("commit_result",{"problem_id":problem_id,"claim_id":claim_id,
            "expected_claim_version":claim_version,"kind":"note","title":title,
            "content":body,"idempotency_key":prefix+":"+key})
        if (r["problem_id"],r["claim_id"],r["claim_version"],r["content_hash"])!=(problem_id,claim_id,claim_version,hashlib.sha256(body.encode("utf-8")).hexdigest()):
            raise ValueError("Unexpected commit binding")
        return r
    actual=hashlib.sha256()
    shards=[]
    size=0
    for i,part in enumerate(_parts(stream)):
        raw=part.encode("utf-8")
        size+=len(raw)
        if size>total or i>=count or (len(raw),hashlib.sha256(raw).hexdigest())!=parts[i]:
            raise ValueError("Local file changed")
        actual.update(raw)
        r=commit(part,str(i),"Certificate bundle shard "+str(i))
        shards.append({"artifact_id":r["artifact_id"],"size_bytes":len(raw),"sha256":r["content_hash"]})
    if size!=total or len(shards)!=count or actual.hexdigest()!=digest:
        raise ValueError("Local file changed; no manifest committed")
    m={"schema_version":1,"total_bytes":total,"sha256":digest,"shards":shards}
    a=commit(json.dumps(m,separators=(",",":")),"manifest","Certificate bundle manifest")
    return {"artifact_id":a["artifact_id"],"manifest_sha256":a["content_hash"],"sha256":digest,
            "size_bytes":total,"shard_count":count,"claim_id":claim_id,"claim_version":claim_version,
            "snapshot_notice":"Historical commit result; inspect current claim revision separately.",
            "certification":False}


def _stage_root():
    return Path(__file__).resolve().parents[1]


def _approved_db(stage, requested):
    # This operator-maintained allowlist is deliberately empty by default.
    # Paths are exact, relative to the trusted stage; never infer approval
    # merely because a file exists beneath it.
    stage=stage.resolve(strict=True)
    requested=Path(requested).absolute()
    db=requested.resolve(strict=True)
    if not db.is_relative_to(stage) or db!=requested or not db.is_file():
        raise ValueError("Expected an explicitly approved isolated database")
    if db.stat().st_nlink!=1:
        raise ValueError("Linked database not allowed")
    for path in (db,*db.parents):
        if path==stage:
            break
        info=path.lstat()
        if path.is_symlink() or getattr(info,"st_file_attributes",0)&0x400:
            raise ValueError("Reparse point not allowed")
    allowed=json.loads((stage/"local-import-allowed.json").read_text(encoding="utf-8-sig"))
    if not isinstance(allowed,list) or db.relative_to(stage).as_posix() not in allowed:
        raise ValueError("Database is not operator-allowlisted")
    return db


class _ExistingDatabase(HubDatabase):
    """Local-only adapter: never calls schema creation or migration."""
    def __init__(self, path, *, readonly, identity):
        self.db_path=path
        self.readonly=readonly
        self.identity=identity

    def _connect(self):
        info=self.db_path.stat()
        if (info.st_dev,info.st_ino)!=self.identity or info.st_nlink!=1:
            raise PermissionBoundaryError("Approved database identity changed")
        conn=sqlite3.connect(self.db_path.as_uri()+("?mode=ro" if self.readonly else "?mode=rw"),
                             uri=True,timeout=0.5,isolation_level=None,check_same_thread=False)
        try:
            info=self.db_path.stat()
            if (info.st_dev,info.st_ino)!=self.identity or info.st_nlink!=1:
                raise PermissionBoundaryError("Approved database identity changed")
            conn.row_factory=sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=500")
            if self.readonly:
                conn.execute("PRAGMA query_only=ON")
            return conn
        except BaseException:
            conn.close()
            raise


def _authorized_service(db,family,token,handle):
    info=db.stat()
    identity=(info.st_dev,info.st_ino)
    ro=_ExistingDatabase(db,readonly=True,identity=identity)
    worker,_=worker_identity._identity(handle,family)
    # Same token hash and enrolled-worker checks as MCP, on one read-only
    # snapshot. Invalid credentials or incomplete migration never open RW.
    with ro.read_tx() as c:
        st=v4_migration.migration_state(c)
        if not st["migrated"] or st["mode"]!="ACTIVE":
            raise PermissionBoundaryError("Existing ACTIVE migrated database required")
        for actor,secret in ((family,token),(worker,handle)):
            row=c.execute("SELECT role,token_hash FROM actors WHERE actor_id=?",(actor,)).fetchone()
            if not row or row["role"]!="AI" or not hmac.compare_digest(row["token_hash"],hashlib.sha256(secret.encode()).hexdigest()):
                raise PermissionBoundaryError("Invalid local importer credentials")
        if not worker_identity.enrolled(c,worker):
            raise PermissionBoundaryError("Enrolled worker required")
    # Ephemeral service secret: never reads/creates persistent verifier keys.
    # Only note commits are exposed by the local callback; no verifier runs.
    return ResearchHubService(_ExistingDatabase(db,readonly=False,identity=identity),
                              verifier_secret=secrets.token_bytes(32))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",required=True,type=Path)
    p.add_argument("--file",required=True,type=Path)
    p.add_argument("--problem-id",required=True)
    p.add_argument("--claim-id",required=True)
    p.add_argument("--claim-version",required=True,type=int)
    p.add_argument("--sha256",required=True)
    p.add_argument("--family",required=True,choices=["gpt","neon"])
    a=p.parse_args()
    stage=_stage_root()
    try:
        db=_approved_db(stage,a.db)
    except (OSError,ValueError) as exc:
        p.error(str(exc))
    if not sys.stdin.isatty():
        p.error("Interactive credential entry required")
    token=getpass.getpass("Existing family transport token: ")
    handle=getpass.getpass("Existing enrolled worker handle: ")
    # No child process, schema initialization, migration, or verifier secret
    # file. Preserve the original MCP dispatcher including per-call fences.
    os.environ["MATH_HUB_REQUIRE_INVITES"]="1"
    os.environ["MATH_HUB_REQUIRE_WORKER"]="1"
    svc=_authorized_service(db,a.family,token,handle)
    session=uuid.uuid4().hex
    def call(name,args):
        if name!="commit_result" or args.get("kind")!="note":
            raise PermissionBoundaryError("Local importer is note-only")
        return dispatch_tool(svc,name,dict(args,worker_handle=handle),
                             actor_id=a.family,auth_token=token,session_id=session)
    with a.file.open("rb") as stream:
        result=import_bundle(call,stream,problem_id=a.problem_id,claim_id=a.claim_id,
                             claim_version=a.claim_version,expected_sha256=a.sha256)
    print(json.dumps(result))


if __name__=="__main__":
    main()
