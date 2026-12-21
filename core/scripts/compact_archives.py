"""Offline, reversible compression for historical archive snapshots.

Never call from MCP. All database writers/readers must be stopped for a
format migration. Backup required for mutations. No automatic VACUUM.
"""
import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub import archive_storage as storage, v4_ngram as r2


def scan(conn,mode):
    cursor=""
    count=changed=raw_bytes=0
    before=hashlib.sha256()
    after=hashlib.sha256()
    while True:
        row=conn.execute("SELECT archive_id,snapshot_json FROM research_archives WHERE archive_id>? ORDER BY archive_id LIMIT 1",(cursor,)).fetchone()
        if row is None: break
        cursor=row["archive_id"]
        original=storage.raw_snapshot(conn,row)
        raw=original.encode("utf-8")
        before.update(cursor.encode()+b"\0"+hashlib.sha256(raw).digest())
        raw_bytes+=len(raw)
        if mode=="compact": changed+=storage.compact(conn,row)
        elif mode=="restore": changed+=storage.restore(conn,row)
        reread=conn.execute("SELECT archive_id,snapshot_json FROM research_archives WHERE archive_id=?",(cursor,)).fetchone()
        actual=storage.raw_snapshot(conn,reread).encode("utf-8")
        if actual!=raw: raise RuntimeError("Historical archive roundtrip mismatch")
        after.update(cursor.encode()+b"\0"+hashlib.sha256(actual).digest())
        count+=1
    if before.digest()!=after.digest(): raise RuntimeError("Archive digest mismatch")
    return dict(archives=count,changed=changed,raw_bytes=raw_bytes,archive_digest=after.hexdigest())


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("compact","restore","verify"))
    p.add_argument("--db",type=Path,required=True)
    p.add_argument("--backup",type=Path)
    p.add_argument("--offline-confirm",action="store_true")
    p.add_argument("--require-legacy",action="store_true",help="Verify no compact rows remain before a legacy rollback")
    p.add_argument("--rebuild-r2",action="store_true",help="Explicitly repair and rebuild R2 after schema change")
    args=p.parse_args()
    db=args.db.resolve(strict=True)
    mutate=args.mode!="verify"
    if args.require_legacy and mutate:p.error("--require-legacy is for verify mode")
    if mutate and (not args.offline_confirm or args.backup is None):
        p.error("Stop all readers/writers; require --offline-confirm and a new --backup file")
    with sqlite3.connect(db.as_uri()+("?mode=rw" if mutate else "?mode=ro"),uri=True,isolation_level=None) as conn:
        conn.row_factory=sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        if conn.execute("PRAGMA quick_check").fetchone()[0]!="ok": raise RuntimeError("Database quick_check failed")
        if mutate:
            dest=args.backup.resolve()
            if dest==db: p.error("Backup must be a separate file")
            with dest.open("xb"): pass
            with sqlite3.connect(dest) as copy:
                conn.backup(copy)
                if copy.execute("PRAGMA quick_check").fetchone()[0]!="ok": raise RuntimeError("Backup quick_check failed")
            conn.execute("BEGIN IMMEDIATE")
            rebuild=False
            try:
                storage.install(conn)
                active_r2=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='v4_meta'").fetchone() and conn.execute("SELECT 1 FROM v4_meta WHERE component='search_r2'").fetchone()
                if active_r2:
                    rebuild=args.rebuild_r2
                    try: valid=bool(r2.stamp(conn))
                    except r2.Unavailable: valid=False
                    if not valid:
                        if not args.rebuild_r2: raise RuntimeError("R2 migration requires --rebuild-r2; no changes committed")
                        r2.install(conn); rebuild=True
                result=scan(conn,args.mode)
                if conn.execute("PRAGMA foreign_key_check").fetchone(): raise RuntimeError("Foreign key check failed")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            if active_r2:
                # Source is committed, but service restart is blocked until
                # the disposable index is successfully rebuilt.
                result["r2_generation"]=r2.refresh(conn,rebuild=rebuild)
                if not r2.stamp(conn) or r2.refresh(conn)!=result["r2_generation"]:raise RuntimeError("R2 repair incomplete")
        else:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            result=scan(conn,"verify")
            if args.require_legacy:
                side=conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='archive_snapshot_payloads'").fetchone()
                if side and conn.execute("SELECT 1 FROM archive_snapshot_payloads LIMIT 1").fetchone():raise RuntimeError("Compact archives remain: legacy rollback forbidden")
                if conn.execute("SELECT 1 FROM research_archives WHERE json_type(snapshot_json,'$._archive_storage_v1') IS NOT NULL LIMIT 1").fetchone():raise RuntimeError("Compact envelope remains")
                result["legacy_compatible"]=True
            conn.rollback()
        print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
