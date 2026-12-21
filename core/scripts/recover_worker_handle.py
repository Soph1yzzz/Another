"""Local operator only. Stop affected sessions before rotating a lost credential."""
import argparse
from math_hub.db import HubDatabase, default_db_path
from admin_worker_handoff import prepare

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--actor-id", required=True)
    p.add_argument("--confirm-id", required=True)
    p.add_argument("--sessions-stopped", action="store_true", required=True)
    a = p.parse_args()
    if a.actor_id != a.confirm_id:
        p.error("Confirmed actor ID must exactly match")
    prepare(a.actor_id, HubDatabase(default_db_path()))
    print("Current encrypted handoff verified. Use admin_worker_handoff.py read from this Windows account.")
