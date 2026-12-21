"""RA1: exact recall, bounded continuation, owner scope and index plans."""
import json
import pytest
from datetime import datetime,timezone,timedelta
from math_hub import another, v4_search, v4_migration as migration, v4_trials as trials, v4_graph as graph
from math_hub.models import ConflictError
from test_v400_d2_audit import hub,as_,IDS

def problem(h,i):
    return h.register_problem(title="search "+str(i),original_statement="True "+str(i),
        source_ref="fixture:search:"+str(i),idempotency_key="p"+str(i),**as_(0))["problem_id"]

def collect(h,view,query,**kw):
    cursor=None;found=[];pages=[]
    for _ in range(300):
        x=another.search_research_knowledge(h,view=view,query=query,cursor=cursor,**kw)
        pages.append(x)
        assert x.get("candidate_rows_examined",0)<=64
        assert len(json.dumps(x,ensure_ascii=False,separators=(",",":")).encode("utf-8"))<=24576
        found.extend(x["results"])
        if not x["has_more"]:
            assert x.get("coverage")=="COMPLETE" and x["next_cursor"] is None
            return found,pages
        assert x["coverage"]=="PARTIAL" and x["status"]=="UNKNOWN"
        assert x["next_cursor"] and x["next_cursor"]!=cursor
        cursor=x["next_cursor"]
    pytest.fail("Search continuation did not terminate")

@pytest.fixture
def evidence_data(hub):
    p,q=problem(hub,1),problem(hub,2)
    assert p!=q
    migration.migrate(hub.db)
    arts=[hub.commit_result(problem_id=x,kind="note",title="a",content="a",**as_(j)) for j,x in enumerate((p,q))]
    entries=[]
    for i in range(197):
        j=i%2
        text= {0:"old Needle",1:"%_literal",2:"\u65e5\u672c\u8a9e \u2200 \U0001d53d",3:"quote '",4:"\u03a9"}.get(i,"unrelated")
        if i==5:text="x"*620+"needle"
        entries.append(("s%04d"%i,(p,q)[j],arts[j]["artifact_id"],arts[j]["content_hash"],"method","FAILED",text,"limit","no",IDS[j],
                        "2026-12-12T00:00:%02d+00:00"%(i//70)))
    with hub.db.write_tx() as c:c.executemany("INSERT INTO strategy_outcomes VALUES(?,?,?,?,?,?,?,?,?,?,?)",entries)
    return p,q

@pytest.mark.parametrize("query",["needle","%_","\u65e5","\u2200","\U0001d53d","'","\u03a9","\u03c9","absent"])
def test_ra1_global_evidence_exact_recall(hub,evidence_data,query):
    with hub.db.read_tx() as c:
        oracle=[r[0] for r in c.execute("""SELECT outcome_id FROM strategy_outcomes
            WHERE instr(lower(strategy),lower(?))>0 OR instr(lower(findings),lower(?))>0 OR instr(lower(limitations),lower(?))>0
            ORDER BY created_at DESC,outcome_id""",(query,query,query))]
    rows,pages=collect(hub,"evidence",query,limit=1)
    assert [r["outcome_id"] for r in rows]==oracle
    assert not pages[0]["results"] and pages[0]["has_more"] and pages[0]["status"]=="UNKNOWN"
    assert sum(x["candidate_rows_examined"] for x in pages)==197

def test_ra1_global_mine_and_offset(hub,evidence_data):
    with hub.db.read_tx() as c:
        oracle=[r[0] for r in c.execute("SELECT outcome_id FROM strategy_outcomes WHERE actor_id=? AND instr(findings,'unrelated')>0 ORDER BY created_at DESC,outcome_id",(IDS[0],))]
    rows,_=collect(hub,"evidence","unrelated",scope={"mine_only":True},actor_id=IDS[0],limit=13)
    assert [r["outcome_id"] for r in rows]==oracle
    # The first request skips matches, not raw candidates. A cursor carries
    # remaining skip across windows without discarding older rare results.
    a=another.search_research_knowledge(hub,view="evidence",query="needle",limit=1,offset=1)
    seen=[]
    for _ in range(10):
        seen.extend(x["outcome_id"] for x in a["results"])
        if not a["has_more"]:break
        a=another.search_research_knowledge(hub,view="evidence",query="needle",limit=1,cursor=a["next_cursor"])
    assert seen==["s0005"]

def test_ra1_composition_exact_recall_and_live_claim_revision(hub):
    p,q=problem(hub,1),problem(hub,2)
    migration.migrate(hub.db)
    ids=[]
    for i in range(75):
        pid=(p,q)[i%2]
        title="unrelated" if i>2 else ["\u6570\u5b66 %_","irrelevant","old needle"][i]
        c=hub.propose_claim(problem_id=pid,title=title,statement="claim "+str(i),formal_statement="theorem t"+str(i)+" : True",**as_(i%2))
        a=hub.commit_result(problem_id=pid,claim_id=c["claim_id"],kind="lean_proof",title="proof "+str(i),content="theorem t"+str(i)+" : True := trivial",**as_(i%2))
        ids.append((c,a))
    # One shared claim with a current title that matches on both artifacts.
    c,a=ids[0]
    second=hub.commit_result(problem_id=p,claim_id=c["claim_id"],kind="lean_proof",title="second proof",content="theorem t0 : True := by trivial",**as_(0))
    with hub.db.write_tx() as conn:
        conn.execute("UPDATE claims SET title='updated \u2200 needle' WHERE claim_id=?",(c["claim_id"],))
        conn.execute("UPDATE artifacts SET created_at='2026-12-12T00:00:00+00:00'")
    for query in ("needle","\u2200","t0","absent","proof","%_"):
        with hub.db.read_tx() as conn:
            oracle=[r[0] for r in conn.execute("""SELECT a.artifact_id FROM artifacts a JOIN claims c ON c.claim_id=a.claim_id
                WHERE a.kind='lean_proof' AND (instr(lower(a.title),lower(?))>0 OR instr(lower(c.title),lower(?))>0 OR instr(lower(c.formal_statement),lower(?))>0)
                ORDER BY a.created_at DESC,a.artifact_id""",(query,query,query))]
        rows,_=collect(hub,"composition",query,limit=7)
        assert [r["artifact_id"] for r in rows]==oracle
    rows,_=collect(hub,"composition","needle",limit=2)
    assert {x["artifact_id"] for x in rows}=={a["artifact_id"],second["artifact_id"],ids[2][1]["artifact_id"]}

def test_ra1_trial_scope_direct_and_large_exact(hub,evidence_data):
    p,q=evidence_data
    with hub.db.write_tx() as c:
        c.execute("INSERT INTO research_dispatch VALUES(?,?,?)",(IDS[0],p,(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()))
        trial=dict(c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'",(IDS[0],)).fetchone())
        for i in (0,6):
            c.execute("INSERT INTO v4_trial_ref VALUES(?,?,?,?,?)",(trial["trial_id"],"strategy","s%04d"%i,"RESULT",trial["assigned_at"]))
    scope={"trial_ref":{"trial_id":trial["trial_id"]}}
    rows,pages=collect(hub,"evidence","needle",scope=scope,actor_id=IDS[0],limit=1)
    assert [x["outcome_id"] for x in rows]==["s0000"]
    assert sum(x["candidate_rows_examined"] for x in pages)==2
    with hub.db.read_tx() as c:
        oracle=[r[0] for r in c.execute("SELECT outcome_id FROM strategy_outcomes WHERE problem_id=? AND actor_id=? ORDER BY created_at DESC,outcome_id",(p,IDS[0]))]
    with hub.db.write_tx() as c:
        for i in oracle:
            c.execute("INSERT OR IGNORE INTO v4_trial_ref VALUES(?,?,?,?,?)",(trial["trial_id"],"strategy",i,"RESULT",trial["assigned_at"]))
    rows,_=collect(hub,"evidence","unrelated",scope=scope,actor_id=IDS[0],limit=11)
    assert [x["outcome_id"] for x in rows]==[x for x in oracle if int(x[1:])>5]
    other=another.search_research_knowledge(hub,view="evidence",query="needle",scope=scope,actor_id=IDS[1])
    missing=another.search_research_knowledge(hub,view="evidence",query="needle",scope={"trial_ref":{"trial_id":"missing"}},actor_id=IDS[1])
    assert other==missing

def test_ra1_index_upgrade_and_cursor_staleness(hub,evidence_data):
    p,q=evidence_data
    first=another.search_research_knowledge(hub,view="evidence",query="absent")
    # Emulate an intact earlier D2 staging schema, not a corrupt database:
    # old metadata matches the prior schema. Explicit migration only.
    with hub.db.write_tx() as c:
        for idx in v4_search.INDEX_NAMES:c.execute("DROP INDEX "+idx)
        c.execute("UPDATE v4_meta SET source_digest=? WHERE component='core'",(migration.schema_fingerprint(c),))
    partial=another.search_research_knowledge(hub,view="evidence",query="needle")
    assert partial["status"]=="UNKNOWN" and partial["budget_reason"]=="SEARCH_INDEX_UNAVAILABLE"
    assert migration.migrate(hub.db)["status"]=="INDEXES_UPDATED"
    assert migration.migrate(hub.db)["status"]=="ALREADY_MIGRATED"
    with pytest.raises(ConflictError):
        another.search_research_knowledge(hub,view="evidence",query="absent",cursor=first["next_cursor"])
    rows,_=collect(hub,"evidence","needle")
    assert [x["outcome_id"] for x in rows]==["s0000","s0005"]
