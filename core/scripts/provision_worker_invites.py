"""Local operator only; never send a batch of invitations to one researcher."""
import argparse
from math_hub.db import HubDatabase,default_db_path
from math_hub.worker_identity import issue_invite
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--family",choices=("gpt","neon","both"),default="both")
    p.add_argument("--count",type=int,default=3)
    p.add_argument("--ttl-hours",type=int,default=72)
    a=p.parse_args()
    if not 1<=a.count<=16: p.error("count must be 1..16")
    db=HubDatabase(default_db_path())
    for f in ("gpt","neon") if a.family=="both" else (a.family,):
        for i in range(a.count):print(f"{f.upper()} {i+1}: {issue_invite(db,f,a.ttl_hours)}")
