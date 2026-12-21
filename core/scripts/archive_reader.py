"""Read-only archive inspection; no writer credentials are loaded."""
import argparse
import json
import sqlite3
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub import archive_storage
p=argparse.ArgumentParser()
p.add_argument("--db",required=True)
p.add_argument("--archive-id")
p.add_argument("--limit",type=int,default=100)
a=p.parse_args()
with sqlite3.connect(Path(a.db).resolve().as_uri()+"?mode=ro",uri=True) as conn:
    conn.row_factory=sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    if a.archive_id:
        row=conn.execute("SELECT * FROM research_archives WHERE archive_id=?",(a.archive_id,)).fetchone()
        if row is None: raise SystemExit("Archive not found")
        result=dict(row); result["snapshot"]=json.loads(archive_storage.raw_snapshot(conn,row)); result.pop("snapshot_json")
    else:
        result=[dict(r) for r in conn.execute("SELECT archive_id, problem_id, claim_id, status, created_at FROM research_archives ORDER BY created_at DESC LIMIT ?",(max(1,min(a.limit,1000)),))]
    print(json.dumps(result,ensure_ascii=True,indent=2))
