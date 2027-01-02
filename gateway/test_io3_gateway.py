import time, secrets, json, socket, os, subprocess, tempfile, shutil
from pathlib import Path
from http.client import HTTPConnection
from test_gateway_polish import BACKEND

base=Path(__file__).resolve().parent
def check(prime,third=0,fourth=0):
    with tempfile.TemporaryDirectory(dir=base) as folder:
        root=Path(folder)
        for name in ('server_gpt_repaired_keyed.mjs','call_trace.mjs', 'backend_pool.mjs',"copy_catalog.mjs"):
            shutil.copy2(base/name,root/name)
        (root/'stdio_gpt.py').write_text(BACKEND,encoding='utf8')
        token=secrets.token_hex(32)
        (root/'gpt.http.token').write_text(token)
        with socket.socket() as s:
            s.bind(('127.0.0.1',0))
            port=s.getsockname()[1]
        env=dict(os.environ,MATH_GATEWAY_PORT=str(port),MATH_GATEWAY_TOKEN_DIR=folder,
                 MATH_GATEWAY_TRACE_DIR=folder,MATH_HUB_ROOT=folder,MATH_GATEWAY_PRIME=str(prime),MATH_GATEWAY_PRIME_THIRD=str(third),MATH_GATEWAY_PRIME_FOURTH=str(fourth))
        proc=subprocess.Popen(['node','server_gpt_repaired_keyed.mjs'],env=env,cwd=root,
                               stdout=subprocess.DEVNULL)
        def call(method=None,params=None,auth=token):
            c=HTTPConnection('127.0.0.1',port,timeout=8)
            payload=json.dumps(dict(jsonrpc='2.0',id=1,method=method,params=params)) if method else None
            c.request('POST' if method else 'GET','/gpt/mcp' if method else '/metrics',payload,
                      {'Authorization':'Bearer '+auth,'Accept':'application/json, text/event-stream',
                       'Content-Type':'application/json'})
            r=c.getresponse()
            data=r.read()
            c.close()
            assert r.status==(200 if auth==token else 401),(r.status,data[:100])
            return json.loads(data)
        try:
            for i in range(150):
                assert proc.poll() is None
                try:
                    m=call()
                    if m['warmup']['state'] in ('ready','off'):break
                except ConnectionError:pass
                time.sleep(.1)
            assert m['calls']==0 and m['lifecycle']['backend_started']==2*prime+third+fourth,m
            assert not (root/'writes').exists()
            call(auth='invalid')
            r=call('tools/call',dict(name='get_hub_capabilities',arguments={}))
            assert 'result' in r and not r['result'].get('isError'),r
            payload=json.loads(r['result']['content'][0]['text'])
            assert payload['values']==[2**60+1,2.0,True,None,'日本語  𝔽']
            assert payload['tools']==['commit_result','get_hub_capabilities']
            assert payload['features']['catalog_digest']!='0'*64
            r=call('tools/call',dict(name='commit_result',arguments={}))
            assert r['result']['isError'] and (root/'writes').read_text()=='1',r
            time.sleep(.25)
            m=call()
            assert m['calls']==2 and m['activeCalls']==0
            assert (root/'writes').read_text()=='1'
            data=''.join(f.read_text() for f in root.glob('*.jsonl'))
            assert token not in data and 'slot_acquired' in data and 'backend_outcome_unknown' in data
            if prime:
                assert [r[0] for r in m['warmup']['phases']].count('connect_finished')==2+third+fourth
                assert 'connect_started' not in data
            else:assert m['lifecycle']['backend_started']==1
            print('PASS',prime,m['warmup'],flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            time.sleep(.3)

for prime in (0,1):check(prime)

check(1,1)
check(1,1,1)
