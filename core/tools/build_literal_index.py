"""Build a disposable accelerator from a read-only local backup."""
import argparse
from pathlib import Path
import sqlite3
import sys
import uuid

root = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"src"))
from math_hub.literal_index import build, digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup",type=Path)
    args = parser.parse_args()
    folder = root/"data"/"diagnostics"/"literal"
    folder.mkdir(parents=True,exist_ok=True)
    if folder.resolve()!=folder or folder.is_symlink():
        raise ValueError("Expected local diagnostics folder")
    temp = folder/(uuid.uuid4().hex+".building")
    db = sqlite3.connect(args.backup.resolve().as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        key = build(db,temp)
        target=folder/(key+".sqlite")
        if target.exists():
            if digest(target)!=key:
                raise ValueError("Unexpected existing digest")
            temp.unlink()
        else:
            temp.rename(target)
        print(key)
    finally:
        db.close()
