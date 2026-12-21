"""Real process crash, exclusive writer and legacy fence on Windows."""
import os
import subprocess
from pathlib import Path
import pytest

SCRIPT = """
import {createTransportTrace} from './call_trace.mjs';
const trace=createTransportTrace('gpt',process.argv[1]);
trace.observe();
const end=Date.now()+5000;
while(trace.metrics().state==='pending' && Date.now()<end)
  await new Promise(resolve=>setTimeout(resolve,10));
console.log(trace.metrics().state);
if(process.argv[2]==='hold')setInterval(()=>{},1000);
else await trace.close();
"""


@pytest.mark.skipif(os.name != "nt", reason="Windows named pipe")
def test_writer_crash(tmp_path):
    cmd=["node","--input-type=module","-e",SCRIPT,str(tmp_path.resolve())]
    root=Path(__file__).resolve().parent
    def probe():
        return subprocess.check_output(cmd,cwd=root,timeout=10,text=True).strip()
    owner=subprocess.Popen(cmd+["hold"],cwd=root,stdout=subprocess.PIPE,text=True)
    try:
        assert owner.stdout.readline().strip()=="ready"
        assert probe()=="unavailable"
    finally:
        owner.kill()
        owner.wait(timeout=10)
    assert probe()=="ready"
    legacy=tmp_path/"another-gpt-local.writer"
    legacy.touch(exist_ok=False)
    assert probe()=="unavailable"
    assert legacy.read_bytes()==b""
