"""Offline synthetic benchmark. No live database, credentials or worker required."""
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from math_hub import another, literal_index
from math_hub.db import HubDatabase, sha256_text
from math_hub.service import ResearchHubService


def run(folder):
    svc = ResearchHubService(HubDatabase(folder / "fixture.db"), verifier_secret=b"synthetic")
    svc.register_actor(actor_id="fixture",display_name="fixture",role="AI",auth_token="synthetic")
    actor = dict(actor_id="fixture",session_id="offline")
    pid = svc.register_problem(title="Synthetic",original_statement="True",source_ref="test",
                               idempotency_key="fixture",**actor)["problem_id"]
    with svc.db.write_tx() as conn:
        for i in range(2000):
            stamp = f"2026-01-01T00:{i//60:02}:{i%60:02}+00:00"
            title = f"title {i}"
            text = (f"common example {i} " * 420) + (" rare needle" if i%157==0 else "")
            conn.execute("""INSERT INTO claims(claim_id,problem_id,title,statement,content_hash,
                            actor_id,session_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                         (f"c{i}",pid,title,"True",sha256_text("True"),"fixture","offline",stamp,stamp))
            conn.execute("""INSERT INTO artifacts(artifact_id,problem_id,kind,title,content,content_hash,
                            actor_id,session_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)""",
                         (f"a{i}",pid,"proof",title,text,sha256_text(text),"fixture","offline",stamp))
    path=folder/"fixture.idx"
    with svc.db.read_tx() as conn:
        key=literal_index.build(conn,path)
    path.rename(folder/(key+".sqlite"))
    svc.commit_result(problem_id=pid,kind="proof",title="late",content="rare needle late",**actor)
    lookup=literal_index.candidates
    times={"literal":[],"accelerated":[],"state":[]}
    checks=0
    try:
        for repeat in range(3):
            for word in ("rare needle","common","missing string","title 17","17","EXAMPLE"):
                for offset in (0,3):
                    answers=[]
                    for mode in (("literal","accelerated") if repeat%2==0 else ("accelerated","literal")):
                        literal_index.candidates=(lambda c,s,p,q:lookup(c,s,p,q,folder)) if mode=="accelerated" else (lambda c,s,p,q:(s,p))
                        tick=time.perf_counter()
                        result=another.search_research_knowledge(svc,query=word,offset=offset,problem_id=pid)
                        times[mode].append((time.perf_counter()-tick)*1000)
                        answers.append(result)
                    if answers[0]!=answers[1]:
                        raise RuntimeError("Search mismatch")
                    checks+=1
            tick=time.perf_counter()
            state=svc.read_state(pid)
            times["state"].append((time.perf_counter()-tick)*1000)
            if len(state["claims"])!=2000:
                raise RuntimeError("State truncated")
    finally:
        literal_index.candidates=lookup
    return {"equivalent":checks, "ms":{k:[len(v),round(statistics.median(v),2),round(max(v),2)]
                                      for k,v in times.items()}}


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="tier-fixture-") as tmp:
        print(json.dumps(run(Path(tmp))))
