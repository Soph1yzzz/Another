"""Local operator only. Never exposed through MCP; advisory state only."""
import argparse
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

STATUSES=("OPEN","IN_PROGRESS","RESOLVED","DEFERRED","DUPLICATE","REJECTED")

def run(db, *, proposal_id=None, status=None, note=None):
    path=Path(db).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Explicit existing DB required")
    if proposal_id is None:
        if status is not None or note is not None:
            raise ValueError("List takes no disposition")
        mode="ro"
    else:
        if status not in STATUSES or not isinstance(note,str) or not 1<=len(note.strip())<=4000:
            raise ValueError("Valid status and nonempty note required")
        mode="rw"
    conn=sqlite3.connect(path.as_uri()+"?mode="+mode,uri=True,timeout=5)
    conn.row_factory=sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        if proposal_id is not None:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                if not conn.execute("SELECT 1 FROM harness_improvement_proposals WHERE proposal_id=?",(proposal_id,)).fetchone():
                    raise ValueError("Unknown proposal")
                conn.execute("INSERT INTO harness_improvement_dispositions(proposal_id,status,note,updated_at) VALUES(?,?,?,?) ON CONFLICT(proposal_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_at=excluded.updated_at",(proposal_id,status,note.strip(),datetime.now(timezone.utc).isoformat()))
        return [dict(r) for r in conn.execute("SELECT p.proposal_id,p.title,p.created_at,coalesce(d.status,'OPEN') AS status,d.note,d.updated_at FROM harness_improvement_proposals p LEFT JOIN harness_improvement_dispositions d USING(proposal_id) WHERE (? IS NULL OR p.proposal_id=?) ORDER BY p.created_at DESC,p.proposal_id DESC",(proposal_id,proposal_id))]
    finally:
        conn.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db",required=True)
    commands=parser.add_subparsers(dest="command",required=True)
    commands.add_parser("list")
    update=commands.add_parser("set")
    update.add_argument("proposal_id")
    update.add_argument("status",choices=STATUSES)
    update.add_argument("--note",required=True)
    args=parser.parse_args()
    print(json.dumps(run(args.db,proposal_id=getattr(args,"proposal_id",None),status=getattr(args,"status",None),note=getattr(args,"note",None)),ensure_ascii=False,indent=2))
if __name__=="__main__":
    main()
