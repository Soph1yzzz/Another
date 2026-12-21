"""Local Windows operator-only recovery. Never expose this as a research MCP tool."""
import argparse
import getpass
import hmac
import json
from pathlib import Path
import re
import sqlite3

from math_hub.db import HubDatabase, default_db_path
from math_hub.worker_handoff import force_handoff
from math_hub.worker_vault import HandoffUnavailable, VaultError, identify, directory, dpapi
from math_hub import worker_vault, worker_identity

def db_read():
    c = sqlite3.connect(Path(default_db_path()).resolve().as_uri() + '?mode=ro', uri=True)
    c.row_factory = sqlite3.Row
    return c

def load(actor, conn=None):
    actor=identify(actor)
    if conn is None:
        from contextlib import closing
        with closing(db_read()) as c:
            return load(actor,c)
    return worker_vault.load(actor, conn, folder=directory(), crypt=dpapi)

def store(bundle):
    worker_vault.store(bundle, folder=directory(), crypt=dpapi)

def status(actor):
    try:
        load(actor)
        return "CURRENT"
    except HandoffUnavailable as exc:
        return exc.reason_code
    except (OSError, KeyError, RuntimeError):
        return "HANDOFF_UNREADABLE"

def import_current(actor, handle, db):
    """Local operator, existing secret only; does not update the database."""
    actor = identify(actor)
    family = worker_identity.family_of(actor)
    resolved, _ = worker_identity._identity(handle, family)
    if resolved != actor:
        raise HandoffUnavailable("Handle does not identify the requested researcher", "WORKER_HANDLE_REJECTED")
    with worker_identity.worker_operation(db, actor):
        with db.read_tx() as c:
            row = c.execute("SELECT token_hash, role FROM actors WHERE actor_id=?", (actor,)).fetchone()
            if not row or row["role"] != "AI" or not worker_identity.enrolled(c, actor) or not hmac.compare_digest(row["token_hash"], worker_vault.digest(handle)):
                raise HandoffUnavailable("Handle does not match the current enrolled researcher", "WORKER_HANDLE_REJECTED")
            store(worker_vault.minimal_bundle(actor, handle))
            load(actor, c)

def prepare(actor, db):
    def restore(c):
        try:
            return load(actor,c)
        except HandoffUnavailable as exc:
            if exc.reason_code in ("HANDOFF_MISSING", "HANDOFF_STALE"):
                return None
            raise
    force_handoff(db,actor,persist=store,restore=restore)
    with db.read_tx() as c:
        load(actor,c)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='action', required=True)
    ls = sub.add_parser('list')
    ls.add_argument('--provider', choices=['gpt','neon'])
    rd = sub.add_parser('read')
    rd.add_argument('--actor-id', required=True)
    st = sub.add_parser('status')
    st.add_argument('--actor-id', required=True)
    imp = sub.add_parser('import-current')
    imp.add_argument('--actor-id', required=True)
    imp.add_argument('--confirm-id', required=True)
    issue = sub.add_parser('issue')
    issue.add_argument('--actor-id', required=True)
    issue.add_argument('--confirm-id', required=True)
    issue.add_argument('--sessions-stopped', action='store_true', required=True)
    prep = sub.add_parser('prepare')
    prep.add_argument('--actor-id', required=True)
    prep.add_argument('--confirm-id', required=True)
    prep.add_argument('--sessions-stopped', action='store_true', required=True)
    a = p.parse_args()
    if a.action == 'list':
        with db_read() as c:
            rows = c.execute('SELECT actor_id,display_name,role FROM actors ORDER BY actor_id').fetchall()
        for row in rows:
            actor = row['actor_id']
            if not re.fullmatch(r'(?:gpt|neon)-[0-9a-f]{32}',actor) or (a.provider and not actor.startswith(a.provider+'-')):
                continue
            state = status(actor)
            print(json.dumps({**dict(row), 'current_handoff_available': state == "CURRENT", 'handoff_status': state}, ensure_ascii=False))
        return
    actor = identify(a.actor_id)
    if a.action == 'status':
        print(json.dumps({"researcher_id": actor, "handoff_status": status(actor)}))
        return
    if a.action in ('issue','prepare','import-current'):
        if actor != a.confirm_id:
            p.error('Confirmation must match researcher ID')
        db=HubDatabase(default_db_path())
        if a.action == 'import-current':
            # Never accept a credential as a command-line argument.
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                handle = getpass.getpass("Current private worker handle: ")
            import_current(actor, handle, db)
            print('Current encrypted handoff verified. No credential rotation.')
        elif a.action == 'prepare':
            prepare(actor,db)
            print('Current encrypted handoff verified. Use read from this Windows account.')
        else:
            force_handoff(db, actor, persist=store)
            load(actor)
            print('Reissued; encrypted handoff stored and verified. Use read from this Windows account.')
    else:
        print(json.dumps(load(actor), ensure_ascii=False, indent=2))

if __name__ == '__main__':
    try:
        main()
    except (HandoffUnavailable, VaultError) as exc:
        import sys
        print(json.dumps({"error": type(exc).__name__, "code": exc.reason_code, "message": str(exc)}), file=sys.stderr)
        raise SystemExit(1) from None

