"""Offline WSL/Linux maintenance for derived module cache; dry-run by default.

Stop verifier processes before applying. Does not read/write the hub DB, keys,
or signed evidence. Stale attestations become harmless cache misses.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import time

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("namespace",help="Exact 64-hex DB cache namespace")
    p.add_argument("--older-than-days",type=int,default=30)
    p.add_argument("--apply",action="store_true",help="Delete only eligible derived cache entries")
    a=p.parse_args()
    if not re.fullmatch("[0-9a-f]{64}",a.namespace) or a.older_than_days<0:
        p.error("Expected exact hex namespace and nonnegative age")
    root=Path.home()/".another-trusted-modules-v1"/a.namespace
    if not root.exists(): return
    if root.resolve()!=root or root.is_symlink() or root.stat().st_uid!=os.getuid():
        raise RuntimeError("Unsafe cache namespace")
    cutoff=time.time()-a.older_than_days*86400
    for entry in sorted(root.iterdir()):
        if not re.fullmatch("[0-9a-f]{64}",entry.name) or entry.is_symlink() or entry.resolve()!=entry:
            continue
        if entry.stat().st_uid!=os.getuid() or entry.stat().st_mtime>cutoff: continue
        if not (entry.is_dir() or entry.is_file()): continue
        print(("remove" if a.apply else "would remove"),entry.name)
        if a.apply:
            if entry.is_dir(): shutil.rmtree(entry)
            else: entry.unlink()

if __name__=="__main__": main()
