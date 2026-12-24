import base64
import hashlib
import sys
from pathlib import Path
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from math_hub.db import HubDatabase
from math_hub.service import ResearchHubService
from math_hub.mcp_server import dispatch_tool
from math_hub.models import ConflictError, PermissionBoundaryError
from math_hub.research_cycle import CHECKS

@pytest.fixture
def hub(tmp_path,monkeypatch):
    monkeypatch.setenv("MATH_HUB_REQUIRE_WORKER","1")
    monkeypatch.delenv("MATH_HUB_REQUIRE_NOVELTY",raising=False)
    svc=ResearchHubService(HubDatabase(tmp_path/"isolated.db"),verifier_secret=b"test")
    for family in ("gpt","neon"):
        svc.register_actor(actor_id=family,display_name=family,role="AI",auth_token=family+"-test")
    def call(f,n,a):
        return dispatch_tool(svc,n,a,actor_id=f,auth_token=f+"-test",session_id=(__import__("uuid").uuid4().hex if n=="join_research" else a.get("worker_handle","anonymous")))
    workers={k:call(f,"join_research",{}) for k,f in (("a","gpt"),("b","neon"),("c","gpt"))}
    def work(k,n,**a):
        w=workers[k]
        return call(w["model_family"],n,{**a,"worker_handle":w["worker_handle"]})
    pid=work("a","register_problem",title="Example",original_statement="Open problem",source_ref="https://example.org/p",idempotency_key="p")["problem_id"]
    cid=work("a","propose_claim",problem_id=pid,title="proof",statement="candidate",math_result_kind="PROOF_CANDIDATE")["claim_id"]
    return svc,call,work,workers,pid,cid

def test_dialogue_and_lane_delivery(hub):
    svc,call,work,workers,pid,cid=hub
    args=dict(problem_id=pid,recipient_id=workers["a"]["worker_id"],kind="REVISION_REQUEST",body="The rank inequality needs proof.",claim_id=cid,claim_version=1,idempotency_key="m")
    m=work("b","send_research_message",**args)
    assert work("b","send_research_message",**args)==m
    with pytest.raises(ConflictError): work("b","send_research_message",**{**args,"claim_version":99,"idempotency_key":"bad"})
    with pytest.raises(PermissionBoundaryError): work("b","send_research_message",**{**args,"recipient_id":workers["b"]["worker_id"],"idempotency_key":"self"})
    with pytest.raises(PermissionBoundaryError): call("gpt","list_research_messages",{})
    assert work("c","list_research_messages")==[]
    assert work("a","next_research_problem")["message"]["message_id"]==m["message_id"]
    # Delivery must not be consumed until explicitly handled.
    assert work("a","next_research_problem")["action"]=="INBOX"
    with pytest.raises(PermissionBoundaryError): work("b","acknowledge_research_message",message_id=m["message_id"],disposition="ACKNOWLEDGED",note="spoof")
    with pytest.raises(PermissionBoundaryError): work("c","send_research_message",problem_id=pid,recipient_id=workers["b"]["worker_id"],kind="RESPONSE",body="spoof",claim_id=cid,claim_version=1,reply_to=m["message_id"],idempotency_key="reply")
    reply=work("a","send_research_message",problem_id=pid,recipient_id=workers["b"]["worker_id"],kind="RESPONSE",body="I will prove it separately.",claim_id=cid,claim_version=1,reply_to=m["message_id"],idempotency_key="reply")
    assert work("a","list_research_messages",unread_only=True)==[]
    assert work("b","next_research_problem")["message"]["message_id"]==reply["message_id"]
    ack=dict(message_id=reply["message_id"],disposition="ACKNOWLEDGED",note="Received")
    assert work("b","acknowledge_research_message",**ack)==work("b","acknowledge_research_message",**ack)
    with pytest.raises(ConflictError): work("b","acknowledge_research_message",**{**ack,"note":"different"})
    aid=work("a","commit_result",problem_id=pid,claim_id=cid,expected_claim_version=1,kind="proof",title="proof",content="proof")["artifact_id"]
    t=dict(claim_id=cid,artifact_id=aid)
    h=work("a","get_lane_target",**t)["target_hash"]
    target={**t,"expected_target_hash":h}
    work("a","request_lane_review",**target,disposition="PROOF_CANDIDATE")
    r=work("b","record_lane_review",**target,verdict="MISALIGNED",checks={k:"Needs repair" for k in CHECKS})
    inbox=work("a","next_research_problem")
    assert inbox["action"]=="INBOX" and inbox["message"]["lane_review_id"]==r["review_id"]
    assert work("a","read_lane_review",review_id=r["review_id"])["checks"]=={k:"Needs repair" for k in CHECKS}
    work("a","acknowledge_research_message",message_id=inbox["message"]["message_id"],disposition="DEFERRED",note="Need a new argument")
    assert work("a","next_research_problem")["action"]!="INBOX"
    # A conflicting independent positive review does not erase a rejection.
    good=work("c","record_lane_review",**target,verdict="ALIGNED",checks={k:"Finding" for k in CHECKS})
    with pytest.raises(ConflictError): work("a","archive_research",**target,review_id=good["review_id"],disposition="PROOF_CANDIDATE")
    assert work("a","list_lane_queue")[0]["status"]=="REVISION_REQUIRED"
    with pytest.raises(ConflictError): work("a","archive_research",**target,review_id=good["review_id"],disposition="STALLED")
    assert work("a","get_hub_capabilities")["hub_version"]=="3.9.2"
    # Simulate an older rejected target having no message yet.
    with svc.db.write_tx() as conn:
        conn.execute("DELETE FROM research_message_receipts WHERE message_id=?",(inbox["message"]["message_id"],))
        conn.execute("DELETE FROM research_messages WHERE message_id=?",(inbox["message"]["message_id"],))
    assert work("a","next_research_problem")["message"]["lane_review_id"]==r["review_id"]

def test_attachments_bound_to_archive_and_tamper_detection(hub):
    svc,_,work,_,pid,cid=hub
    binary=b"\x00\xffproof"
    files=[dict(filename="check.py",kind="SOURCE",encoding="utf8",content="print(1)"),dict(filename="proof.lrat",kind="CERTIFICATE",encoding="base64",content=base64.b64encode(binary).decode())]
    args=dict(problem_id=pid,claim_id=cid,expected_claim_version=1,kind="proof",title="proof",content="proof",attachments=files,idempotency_key="artifact")
    a=work("a","commit_result",**args)
    assert work("a","commit_result",**args)==a
    assert len(a["attachments"])==2
    with pytest.raises(ValueError): work("a","commit_result",**{**args,"idempotency_key":"traversal","attachments":[{**files[0],"filename":"../evil.py"}]})
    with pytest.raises(ValueError): work("a","commit_result",**{**args,"idempotency_key":"fake","metadata":{"attachments_v1":[]}})
    with pytest.raises(ValueError): work("a","commit_result",**{**args,"idempotency_key":"big","attachments":[{**files[0],"content":"x"*(512*1024+1)}]})
    aid=a["artifact_id"]
    data=work("b","read_artifact_attachment",artifact_id=aid,filename="proof.lrat",limit=2)
    assert data["sha256"]==hashlib.sha256(binary).hexdigest()
    assert base64.b64decode(data["content_base64"])==binary[:2] and data["next_offset"]==2
    assert base64.b64decode(work("b","read_artifact_attachment",artifact_id=aid,filename="proof.lrat",offset=2)["content_base64"])==binary[2:]
    t=dict(claim_id=cid,artifact_id=aid)
    target=work("a","get_lane_target",**t)
    h=target["target_hash"]
    assert len(work("b","read_artifact",artifact_id=aid)["attachments"])==2
    args={**t,"expected_target_hash":h}
    review=work("b","record_lane_review",**args,verdict="ALIGNED",checks={k:"Finding" for k in CHECKS})
    arc=work("a","archive_research",**args,review_id=review["review_id"],disposition="PROOF_CANDIDATE")
    snap=work("a","read_research_archive",archive_id=arc["archive_id"])["snapshot"]
    assert base64.b64decode(next(x["content_base64"] for x in snap["attachments"] if x["filename"]=="proof.lrat"))==binary
    with svc.db.write_tx() as conn:
        conn.execute("UPDATE artifact_attachments SET data=? WHERE artifact_id=? AND filename=?",(b"tampered",aid,"proof.lrat"))
    with pytest.raises(ConflictError): work("a","get_lane_target",**t)
    # Historical archive remains immutable even if the live database is tampered with.
    assert work("a","read_research_archive",archive_id=arc["archive_id"])["snapshot"]==snap

@pytest.mark.parametrize("migrated", [False, True])
def test_staged_stdio_catalog(tmp_path, migrated):
    import json
    import os
    import subprocess
    root=Path(__file__).resolve().parents[1]
    launcher=root/"stdio.py"
    if not launcher.is_file():
        launcher=root.parent/"gateway"/"stdio.py"
    if not launcher.is_file():
        launcher=root.parent/"MCP謨ｰ蟄ｦ"/"stdio.py"
    if not launcher.is_file():
        pytest.skip("MCP launcher not present in this checkout")
    data=tmp_path/"data"
    credentials=data/"client_credentials"
    credentials.mkdir(parents=True)
    (data/".verifier_secret").write_text("isolated-test-secret")
    svc=ResearchHubService(HubDatabase(data/"research_hub.db"),verifier_secret=b"isolated-test-secret")
    for family in ("gpt","neon"):
        token=family+"-isolated-test"
        (credentials/(family+".token")).write_text(token,encoding="utf-8")
        svc.register_actor(actor_id=family,display_name=family,role="AI",auth_token=token)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(("MATH_", "ANOTHER_", "PYTHON"))}
    env.update(PYTHONPATH=str(root/"src"), PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1",
               MATH_HUB_WORKER_VAULT_DIR=str(data/"handoffs"))
    if migrated:
        from math_hub.v4_migration import migrate
        migrate(svc.db)
    else:
        env["MATH_HUB_V4_LEGACY"]="1"
    reqs=[{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_hub_capabilities","arguments":{}}}]
    for family in ("gpt","neon"):
        p=subprocess.run([sys.executable,"-u",str(launcher),family,str(tmp_path)],input="".join(json.dumps(r)+"\n" for r in reqs),text=True,encoding="utf-8",capture_output=True,env=env,timeout=20,check=True)
        results=[json.loads(line)["result"] for line in p.stdout.splitlines()]
        assert results[0]["serverInfo"]["version"]==("4.0.0" if migrated else "3.9.2")
        names={t["name"] for t in results[1]["tools"]}
        assert len(names)==(84 if migrated else 83)
        assert {"get_research_portfolio","record_discovery_survey"}<=names
        assert {"record_research_preflight","submit_novelty_report","review_novelty","get_novelty_status","send_research_message","list_research_messages","acknowledge_research_message","read_lane_review","read_artifact_attachment","get_hub_capabilities"}<=names
        assert not results[2].get("isError")

