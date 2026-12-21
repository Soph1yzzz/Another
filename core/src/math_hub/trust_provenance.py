"""Author independence from immutable revision and artifact provenance."""
from .models import ConflictError

MAX_DEPENDENCY_DEPTH = 96
MAX_DEPENDENCY_NODES = 4096
MAX_DEPENDENCY_EDGES = 32768

def authors(conn, claim_id, version=None, artifact_id=None):
    c=conn.execute("SELECT claim_id,version,actor_id,parent_claim_id FROM claims WHERE claim_id=?",(claim_id,)).fetchone()
    if c is None: raise ConflictError("Missing claim provenance")
    version=c["version"] if version is None else version
    revision=conn.execute("SELECT actor_id,created_at,content_hash FROM claim_revisions WHERE claim_id=? AND version=?",(claim_id,version)).fetchone()
    if revision is None: raise ConflictError("Missing revision provenance")
    out={revision["actor_id"]}
    if version==c["version"]: out.add(c["actor_id"])
    artifact=conn.execute("SELECT claim_id,claim_version,actor_id,kind,content_hash,created_at FROM artifacts WHERE artifact_id=?",(artifact_id,)).fetchone() if artifact_id else None
    if artifact_id and (artifact is None or artifact["claim_id"]!=claim_id or artifact["claim_version"]!=version):
        raise ConflictError("Missing exact artifact provenance")
    if artifact: out.add(artifact["actor_id"])
    # Follow actual claim genealogy. Exclude originating author and all exact
    # repeated-content authors (not unrelated authors elsewhere in the hub).
    seen=set()
    while c:
        cid=c["claim_id"]
        if cid in seen: raise ConflictError("Cyclic author provenance")
        seen.add(cid)
        for row in conn.execute("""SELECT actor_id FROM claim_revisions WHERE claim_id=?
          AND created_at<=? AND (content_hash=? OR (? AND version=1))""",
          (cid,revision["created_at"],revision["content_hash"],cid==claim_id)):
            out.add(row["actor_id"])
        if artifact:
            for row in conn.execute("""SELECT actor_id FROM artifacts
                WHERE claim_id=? AND kind=? AND content_hash=? AND created_at<=?""",
                (cid,artifact["kind"],artifact["content_hash"],artifact["created_at"])):
                out.add(row["actor_id"])
        c=conn.execute("SELECT claim_id,version,actor_id,parent_claim_id FROM claims WHERE claim_id=?",(c["parent_claim_id"],)).fetchone() if c["parent_claim_id"] else None
    return out
