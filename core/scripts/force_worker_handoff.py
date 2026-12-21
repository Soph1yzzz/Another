"""Local operator only. Rotate a credential and create a private restart prompt."""
import argparse
import json
import os
import sys
from pathlib import Path
from math_hub.db import HubDatabase, default_db_path
from math_hub.worker_handoff import force_handoff
from math_hub import worker_vault


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--actor-id", required=True)
    p.add_argument("--confirm-id", required=True)
    p.add_argument("--sessions-stopped", action="store_true", required=True)
    p.add_argument("--output", type=Path, required=True, help="New private local file; contains the replacement secret")
    a = p.parse_args()
    if a.actor_id != a.confirm_id:
        p.error("Confirmed actor ID must exactly match")
    # Fail before rotation if the destination cannot be exclusively opened.
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    persisted = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            if os.name == "nt":
                print("Warning: use a user-private NTFS directory; POSIX mode 0600 does not restrict inherited Windows ACLs.", file=sys.stderr)
            def persist(bundle):
                nonlocal persisted
                if os.name == "nt":
                    worker_vault.store(bundle)
                out.write("Resume Another research using the following existing identity and committed-state snapshot. Keep the credential private.\n\n")
                json.dump(bundle, out, ensure_ascii=False, indent=2)
                out.write("\n")
                out.flush()
                os.fsync(out.fileno())
                persisted = True
            force_handoff(HubDatabase(default_db_path()), a.actor_id, persist=persist)
    except BaseException:
        if not persisted:
            a.output.unlink(missing_ok=True)
        raise
    print("Handoff saved to private local file. Previous credential invalidated. Do not publish this file; remove it when no longer needed.")


if __name__ == "__main__":
    main()
