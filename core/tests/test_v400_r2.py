"""RA1-R2 differential and recovery tests. All fixtures are private temp DBs."""
from contextlib import closing
import sqlite3
import pytest
from math_hub import another, v4_ngram as r2, v4_migration
from math_hub.models import ConflictError
from test_v400_global_search import (hub, as_, IDS, evidence_data, collect, problem,
    test_ra1_trial_scope_direct_and_large_exact as trial_check)


def build(h):
    with h.db.write_tx() as c:
        r2.install(c)
        assert v4_migration.migration_state(c)["migrated"]
    with closing(h.db._connect()) as c:
        r2.refresh(c, rebuild=True)
        return r2.path(c)


def search(h,q="needle",**kw):
    return another.search_research_knowledge(h,query=q,view="evidence",**kw)


def test_recall(hub,evidence_data):
    queries=["needle","日","%_","∀","𝔽","Ω","ω","old","'", "absent","method","unrelated","methodold","xxneedle","xxn","xx","x"*300]
    def snapshot():
        return [[r["outcome_id"] for r in collect(hub,"evidence",q,limit=17,**opts)[0]]
                for q,opts in [(q,{}) for q in queries]+[("method",{"scope":{"mine_only":True},"actor_id":IDS[0],"offset":4})]]
    expected=snapshot()
    build(hub)
    assert expected==snapshot()
    for q in queries:
        assert search(hub,q)["search_mode"]=="INDEXED_EXACT"
    assert [r["outcome_id"] for r in collect(hub,"evidence","method",problem_id=evidence_data[0],offset=3)[0]]==[
        x for x in expected[10] if int(x[1:])%2==0][3:]


def test_private(hub,evidence_data):
    build(hub)
    trial_check(hub,evidence_data)


def test_dirty_and_objections(hub,evidence_data):
    build(hub)
    with sqlite3.connect(hub.db.db_path) as c:
        c.execute("UPDATE strategy_outcomes SET findings='retired' WHERE outcome_id='s0000'")
        c.execute("UPDATE strategy_outcomes SET findings='needle' WHERE outcome_id='s0196'")
        c.execute("DELETE FROM strategy_outcomes WHERE outcome_id='s0005'")
        c.execute("""INSERT INTO strategy_outcomes SELECT 'new',problem_id,artifact_id,artifact_hash,
          strategy,outcome,'needle',limitations,transferable,actor_id,'2030' FROM strategy_outcomes WHERE outcome_id='s0001'""")
        for kind in ("OBJECTION","WITHDRAW"):
            c.execute("""INSERT INTO v4_note(note_id,outcome_id,kind,reason,refs_json,author_id,created_at)
                         VALUES(?,'new',?,'reason','{}',?,'2026')""",(kind,kind,IDS[0]))
    x=search(hub)
    assert x["search_mode"]=="INDEXED_WITH_DELTA"
    assert [i["outcome_id"] for i in x["results"]]==["new","s0196"]
    assert x["results"][0]["withdrawn"] and x["results"][0]["disputed"]
    with closing(hub.db._connect()) as c:
        r2.refresh(c)
        r2.refresh(c)
    assert search(hub)["results"]==x["results"]
    assert search(hub)["search_mode"]=="INDEXED_EXACT"


def test_shared_claim(hub):
    p=problem(hub,0)
    v4_migration.migrate(hub.db)
    cl=hub.propose_claim(problem_id=p,title="before",statement="True",formal_statement="old",**as_(0))["claim_id"]
    ids=[hub.commit_result(problem_id=p,claim_id=cl,kind="lean_proof",title=str(i),content=str(i),**as_(0))["artifact_id"] for i in range(3)]
    build(hub)
    with hub.db.write_tx() as c:
        c.execute("UPDATE claims SET title='after',formal_statement='new' WHERE claim_id=?",(cl,))
    for _ in range(2):
        for q in ("before","old","after","new"):
            rows,_=collect(hub,"composition",q,limit=1)
            assert {x["artifact_id"] for x in rows}==(set(ids) if q in ("after","new") else set())
        with closing(hub.db._connect()) as c:
            r2.refresh(c)


@pytest.mark.parametrize("fault",["missing","corrupt","lost","ddl","overflow","update","switch"])
def test_recover(hub,evidence_data,fault,monkeypatch):
    base=build(hub)
    file,gen=r2.published(base)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET findings='new-key' WHERE outcome_id='s0001'")
        if fault=="lost":
            c.execute("DELETE FROM events WHERE event_type='R2_DIRTY'")
        if fault=="ddl":
            sql=dict(r2.triggers())["r2_strategy_outcomes_UPDATE"]
            c.execute("DROP TRIGGER r2_strategy_outcomes_UPDATE")
            c.execute(sql)
        if fault=="overflow":
            c.execute("UPDATE strategy_outcomes SET limitations='new'")
    if fault=="missing":
        file.unlink()
    if fault=="corrupt":
        with sqlite3.connect(file) as d:
            d.execute("DELETE FROM search_posting WHERE gram='nee'")
    if fault in ("switch","update"):
        def stop(*a):
            raise RuntimeError("injected interruption")
        with monkeypatch.context() as m,closing(hub.db._connect()) as c:
            if fault=="switch":
                m.setattr(r2.os,"replace",stop)
            else:
                m.setattr(r2,"add_block",stop)
            with pytest.raises(RuntimeError):
                r2.refresh(c,rebuild=fault=="switch")
            assert gen in base.read_text()
    x=search(hub,"new-key")
    if fault not in ("switch","update"):
        assert x["status"]=="UNKNOWN" and x["index_reason"] and x["next_cursor"]
    with hub.db.write_tx() as c:
        assert c.execute("SELECT count(*) FROM strategy_outcomes").fetchone()[0]==197
        c.execute("UPDATE strategy_outcomes SET strategy='safe' WHERE outcome_id='s0001'")
    build(hub)
    assert [i["outcome_id"] for i in search(hub,"new-key")["results"]]==["s0001"]
    assert [i["outcome_id"] for i in search(hub)["results"]]==["s0000","s0005"]


def test_generation_and_rollback(hub,evidence_data):
    build(hub)
    cursor=search(hub,"method",limit=1)["next_cursor"]
    with closing(hub.db._connect()) as c:
        r2.refresh(c,rebuild=True)
    with pytest.raises(ConflictError):
        search(hub,"method",cursor=cursor)
    with hub.db.write_tx() as c:
        r2.install(c,remove=True)
    assert "search_mode" not in search(hub)


def test_replace_retry(hub,evidence_data,monkeypatch):
    base=build(hub)
    original=r2.os.replace
    attempts=[]
    def replace(tmp,dest):
        if dest==base:
            attempts.append(dest)
            if len(attempts)==1:
                raise PermissionError("sharing violation")
        return original(tmp,dest)
    monkeypatch.setattr(r2.os,"replace",replace)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET strategy='replay' WHERE outcome_id='s0001'")
    with closing(hub.db._connect()) as c:
        r2.refresh(c)
    assert attempts==[base,base]
    assert search(hub,"replay")["search_mode"]=="INDEXED_EXACT"


def test_concurrent_build(hub,evidence_data,monkeypatch):
    build(hub)
    actual=r2.add_block
    def intervening(*args):
        actual(*args)
        if not getattr(intervening,"wrote",False):
            with hub.db.write_tx() as c:
                c.execute("UPDATE strategy_outcomes SET strategy='lowid' WHERE outcome_id='s0000'")
            intervening.wrote=True
    monkeypatch.setattr(r2,"add_block",intervening)
    with closing(hub.db._connect()) as c:
        r2.refresh(c,rebuild=True)
    assert search(hub,"lowid")["results"][0]["outcome_id"]=="s0000"


def test_index_fault_isolated(hub,evidence_data):
    base=build(hub)
    r2.published(base)[0].unlink()
    from test_v38_scheduling import archive
    p,aid,_=archive(hub,91)
    assert p and aid
    assert search(hub)["status"]=="UNKNOWN"


def test_delta_plan_and_marker(hub,evidence_data):
    build(hub)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET strategy='marker' WHERE outcome_id='s0001'")
        sql="SELECT entity_type,entity_id,payload_json FROM events WHERE event_id>? AND event_id<=? AND event_type='R2_DIRTY' ORDER BY event_id LIMIT ?"
        assert any("idx_r2_dirty" in x[3] for x in c.execute("EXPLAIN QUERY PLAN "+sql,(0,1000,33)))
        assert c.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name GLOB 'v4_*'").fetchone()[0]==11
    assert search(hub,"marker")["results"][0]["outcome_id"]=="s0001"



def test_noop_update_does_not_emit_dirty_notifications(hub,evidence_data):
    build(hub)
    with hub.db.write_tx() as c:
        before=r2.stamp(c)
        total=c.execute("SELECT count(*) FROM events WHERE event_type='R2_DIRTY'").fetchone()[0]
        c.execute("UPDATE strategy_outcomes SET findings=findings,limitations=limitations")
        c.execute("UPDATE artifacts SET title=title,kind=kind")
        c.execute("UPDATE claims SET title=title,formal_statement=formal_statement")
        assert r2.stamp(c)==before
        assert c.execute("SELECT count(*) FROM events WHERE event_type='R2_DIRTY'").fetchone()[0]==total
        c.execute("UPDATE strategy_outcomes SET findings='needle' WHERE outcome_id='s0196'")
        after=r2.stamp(c)
        assert after[1]==before[1]+1
        assert r2.changes(c,before,after,10)["evidence"]=={"s0196"}
    assert [x["outcome_id"] for x in search(hub)["results"]]==["s0196","s0000","s0005"]
