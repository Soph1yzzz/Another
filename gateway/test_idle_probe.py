"""Exercise both deployed entrypoints against disposable loopback stubs."""
import json, os, secrets, shutil, socket, subprocess, tempfile, time
from http.client import HTTPConnection
from pathlib import Path
import pytest
from test_gateway_polish import BACKEND


@pytest.mark.parametrize("family,server,launcher",[
    ("gpt","server_gpt_repaired_keyed.mjs","stdio_gpt.py"),
    ("neon","server_neon_repaired_normal.mjs","stdio.py"),
])
def test_idle_probe(family,server,launcher):
    base=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(dir=base) as folder:
        d=Path(folder)
        for f in (server,"call_trace.mjs", "backend_pool.mjs","copy_catalog.mjs"):
            shutil.copy2(base/f,d/f)
        stub=BACKEND.replace("sys.exit(7)", "result=dict(content=[dict(type='text',text='ok')],isError=False)")
        (d/launcher).write_text(stub,encoding="utf8")
        token=secrets.token_hex(32)
        (d/(family+".http.token")).write_text(token)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        env=dict(os.environ,MATH_GATEWAY_PORT=str(port),MATH_GATEWAY_TOKEN_DIR=folder,
                 MATH_GATEWAY_TRACE_DIR=folder,MATH_HUB_ROOT=folder)
        process=subprocess.Popen(["node",server],cwd=d,env=env,stdout=subprocess.PIPE)
        try:
            assert b"ready" in process.stdout.readline()
            for i in range(2):
                if i:time.sleep(5.4)
                conn=HTTPConnection("127.0.0.1",port,timeout=10)
                params={"name":"commit_result","arguments":{"idempotency_key":"never-log-me"},
                        "_meta":{"another/call_ref":"fake"}}
                conn.request("POST","/"+family+"/mcp",json.dumps(dict(jsonrpc="2.0",id=1,
                    method="tools/call",params=params)),{"Authorization":"Bearer "+token,
                    "Accept":"application/json, text/event-stream","Content-Type":"application/json"})
                reply=json.loads(conn.getresponse().read())
                conn.close()
                assert not reply['result'].get('isError')
            time.sleep(.5)
            log="".join(p.read_text() for p in d.glob("*.jsonl"))
            assert token not in log and "never-log-me" not in log
            stages=[json.loads(line).get('stage') for line in log.splitlines()]
            assert (d/'writes').read_text()=='11'
            assert stages.count("queue_entered")==stages.count("slot_acquired")==2
            assert stages.count("idle_probe")==stages.count("probe_complete")==1
            assert stages.index('idle_probe')<stages.index('probe_complete')<max(i for i,s in enumerate(stages) if s=='backend_send_started')
        finally:
            process.terminate()
            process.wait(timeout=10)
            time.sleep(.25)
