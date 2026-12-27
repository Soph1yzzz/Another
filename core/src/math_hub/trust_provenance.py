"""Author independence from immutable revision and artifact provenance."""
from .models import ConflictError
from .snapshot_reads import row as _row, rows as _rows

MAX_DEPENDENCY_NODES = 4096
# A simple path cannot have more edges than distinct nodes minus one.
MAX_DEPENDENCY_DEPTH = MAX_DEPENDENCY_NODES - 1
MAX_DEPENDENCY_EDGES = 32768

def authors(conn, claim_id, version=None, artifact_id=None):
    c=_row(conn, "SELECT claim_id,version,actor_id,parent_claim_id FROM claims WHERE claim_id=?",(claim_id,))
    if c is None: raise ConflictError("Missing claim provenance")
    version=c["version"] if version is None else version
    revision=_row(conn, "SELECT actor_id,created_at,content_hash FROM claim_revisions WHERE claim_id=? AND version=?",(claim_id,version))
    if revision is None: raise ConflictError("Missing revision provenance")
    out={revision["actor_id"]}
    if version==c["version"]: out.add(c["actor_id"])
    artifact=_row(conn, "SELECT claim_id,claim_version,actor_id,kind,content_hash,created_at FROM artifacts WHERE artifact_id=?",(artifact_id,)) if artifact_id else None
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
        for row in _rows(conn,"""SELECT actor_id FROM claim_revisions WHERE claim_id=?
          AND created_at<=? AND (content_hash=? OR (? AND version=1))""",
          (cid,revision["created_at"],revision["content_hash"],cid==claim_id)):
            out.add(row["actor_id"])
        if artifact:
            for row in _rows(conn,"""SELECT actor_id FROM artifacts
                WHERE claim_id=? AND kind=? AND content_hash=? AND created_at<=?""",
                (cid,artifact["kind"],artifact["content_hash"],artifact["created_at"])):
                out.add(row["actor_id"])
        c=_row(conn, "SELECT claim_id,version,actor_id,parent_claim_id FROM claims WHERE claim_id=?",(c["parent_claim_id"],)) if c["parent_claim_id"] else None
    return out
