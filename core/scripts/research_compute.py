"""Optional cooperative CPU allocator for independent local research commands.

Run with the research-tools Python, not the trusted verifier environment.
Does not change OS permissions or constrain the general-purpose terminal.
"""
import argparse
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import psutil

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--threads",type=int,default=4)
    parser.add_argument("--wait",type=int,default=60)
    parser.add_argument("command",nargs=argparse.REMAINDER)
    args=parser.parse_args()
    cmd=args.command[1:] if args.command[:1]==["--"] else args.command
    if not cmd or not 1<=args.threads<=64 or not 0<=args.wait<=3600:
        parser.error("Specify 1-64 threads and a command after --")
    proc=psutil.Process()
    original=proc.cpu_affinity()
    cpus=original[:max(1,len(original)-2)]
    db=sqlite3.connect(Path(__file__).resolve().parents[1]/"data"/"compute_allocations.db",timeout=15,isolation_level=None)
    db.execute("CREATE TABLE IF NOT EXISTS allocations(pid INTEGER PRIMARY KEY, born REAL, cpus TEXT)")
    deadline=time.monotonic()+args.wait
    while True:
        db.execute("BEGIN IMMEDIATE")
        try:
            taken=set()
            for pid,born,cores in db.execute("SELECT * FROM allocations").fetchall():
                try:
                    live=abs(psutil.Process(pid).create_time()-born)<0.01
                except psutil.NoSuchProcess:
                    live=False
                except psutil.AccessDenied:
                    live=True
                if live:
                    taken.update(map(int,cores.split(",")))
                else:
                    db.execute("DELETE FROM allocations WHERE pid=?",(pid,))
            available=[cpu for cpu in cpus if cpu not in taken]
            if available:
                allocated=available[:args.threads]
                db.execute("INSERT INTO allocations VALUES (?,?,?)",(proc.pid,proc.create_time(),",".join(map(str,allocated))))
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        if available:
            break
        if time.monotonic()>=deadline:
            raise SystemExit("No CPU allocation available; try another research task")
        time.sleep(1)
    try:
        proc.cpu_affinity(allocated)
        env=os.environ.copy()
        for key in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS","MATH_RESEARCH_THREADS"):
            env[key]=str(len(allocated))
        print(f"Research allocation: {len(allocated)} logical CPUs",flush=True)
        return subprocess.run(cmd,env=env).returncode
    finally:
        proc.cpu_affinity(original)
        db.execute("DELETE FROM allocations WHERE pid=?",(proc.pid,))
        db.close()

if __name__=="__main__":
    raise SystemExit(main())
