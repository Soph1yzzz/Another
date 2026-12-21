"""Local setup and isolated smoke test for Another."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def environment(base):
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("MATH_", "ANOTHER_", "PYTHON"))}
    env.update(PYTHONPATH=str(base / "core/src"), PYTHONUTF8="1",
               PYTHONDONTWRITEBYTECODE="1", MATH_HUB_ROOT=str(base / "core"),
               MATH_HUB_DB=str(base / "core/data/research_hub.db"),
               MATH_HUB_WORKER_VAULT_DIR=str(base / "core/data/handoffs"))
    return env


def cli(base, *args):
    result = subprocess.run([sys.executable, "-m", "math_hub.cli", *args],
                            env=environment(base), cwd=base, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError("Core CLI failed during " + args[0])
    return json.loads(result.stdout)


def setup(base):
    data = base / "core/data"
    data.mkdir(mode=0o700, exist_ok=False)
    tokens = cli(base, "init")["new_ai_tokens"]
    folder = data / "client_credentials"
    folder.mkdir(mode=0o700)
    for family in ("gpt", "neon"):
        with (folder / (family + ".token")).open("x", encoding="utf8") as f:
            f.write(tokens[family])
    subprocess.run([sys.executable, "-c",
        "from math_hub.db import HubDatabase,default_db_path; "
        "from math_hub.v4_migration import migrate; migrate(HubDatabase(default_db_path()))"],
        cwd=base, env=environment(base), check=True, timeout=90)
    print("Initialized local workspace. No verification signing key was created.")


def exchange(base, family, calls):
    frames = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-03-26","clientInfo":{"name":"doctor","version":"1"},"capabilities":{}}},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}]
    for i,(tool,args) in enumerate(calls):
        frames.append({"jsonrpc":"2.0","id":3+i,"method":"tools/call",
                       "params":{"name":tool,"arguments":args}})
    wire = "".join(json.dumps(frame)+"\n" for frame in frames).encode()
    result = subprocess.run([sys.executable,"-u","gateway/stdio.py",family],cwd=base,
                            input=wire,capture_output=True,env=environment(base),timeout=60)
    result.check_returncode()
    responses = {r["id"]:r for r in map(json.loads,result.stdout.splitlines())}
    if "result" not in responses[1]:
        raise RuntimeError("Initialization failed")
    names = {t["name"] for t in responses[2]["result"]["tools"]}
    if not {"join_research","commit_result","read_artifact"} <= names:
        raise RuntimeError("Missing tools")
    if not calls:
        print(family, len(names), "tools")
        return
    response = responses[len(calls)+2].get("result",{})
    if not response or response.get("isError"):
        raise RuntimeError(calls[-1][0]+" failed in isolated smoke test")
    return json.loads(response["content"][0]["text"])


def doctor():
    with tempfile.TemporaryDirectory(prefix="another-doctor-") as folder:
        b = Path(folder)
        shutil.copytree(ROOT/"core/src", b/"core/src", ignore=shutil.ignore_patterns("__pycache__"))
        (b/"gateway").mkdir()
        shutil.copyfile(ROOT/"gateway/stdio.py", b/"gateway/stdio.py")
        setup(b)
        for family in ("gpt","neon"):
            exchange(b, family, [])
        pid = cli(b,"add-problem","--title","Successor","--statement","Show that 1 + 1 = 2.")["problem_id"]
        invite = subprocess.check_output([sys.executable,"-c",
            "from math_hub.db import HubDatabase,default_db_path; "
            "from math_hub.worker_identity import issue_invite; "
            "print(issue_invite(HubDatabase(default_db_path()),'gpt',1))"],
            cwd=b,env=environment(b),timeout=30).decode().strip()
        handle = exchange(b,"gpt",[("join_research",{"label":"Demo","invite_code":invite})])["worker_handle"]
        text = "Adding one takes 1 to its successor, 2."
        args = dict(problem_id=pid,kind="note",title="Example",content=text,
                    worker_handle=handle,idempotency_key=secrets.token_hex(32))
        saved = exchange(b,"gpt",[("commit_result",args)])
        read = exchange(b,"gpt",[("read_artifact",dict(artifact_id=saved["artifact_id"],worker_handle=handle))])
        if read.get("content") != text:
            raise RuntimeError("Stored text differs")
        print("PASS: isolated write and read across fresh MCP processes. Lean was not run.")


if __name__ == "__main__":
    if sys.version_info < (3,11) or sys.platform != "win32":
        raise SystemExit("Use Windows with Python 3.11.")
    if sys.argv[1:] == ["doctor"]:
        doctor()
    elif sys.argv[1:] == ["init"]:
        if (ROOT/"core/data").exists():
            raise SystemExit("Existing data directory. Refusing to reinitialize.")
        setup(ROOT)
    else:
        raise SystemExit("Usage: python another.py doctor | init")
