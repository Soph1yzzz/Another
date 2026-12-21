"""Final bounded snapshot and disk-budget checks. Only disposable DBs."""
from contextlib import closing
import time
import pytest
from math_hub import another, v4_ngram as r2, v4_search, v4_graph
from math_hub.models import ConflictError
from test_v400_r2 import hub, evidence_data, build, search, as_

@pytest.mark.parametrize("change",["unrelated","new_match","remove_match","objection"])
def test_consistent_snapshot_during_write(hub,evidence_data,monkeypatch,change):
    build(hub)
    old=search(hub)
    original=r2.window
    times=[]
    def during(conn,*args,**kwargs):
        rows=original(conn,*args,**kwargs)
        assert conn.conn.in_transaction
        start=time.monotonic()
        with hub.db.write_tx() as writer:
            if change=="unrelated":
                writer.execute("UPDATE problems SET title='unrelated change' WHERE problem_id=?",(evidence_data[1],))
            elif change=="new_match":
                writer.execute("UPDATE strategy_outcomes SET findings='needle' WHERE outcome_id='s0196'")
            elif change=="remove_match":
                writer.execute("UPDATE strategy_outcomes SET findings='gone' WHERE outcome_id='s0000'")
            else:
                writer.execute("""INSERT INTO v4_note(note_id,outcome_id,kind,reason,refs_json,author_id,created_at)
                    SELECT 'objection','s0000','OBJECTION','test','{}',actor_id,'2026' FROM strategy_outcomes WHERE outcome_id='s0000'""")
        times.append(time.monotonic()-start)
        return rows
    with monkeypatch.context() as m:
        m.setattr(r2,"window",during)
        same=search(hub)
    assert times and times[0]<1.0
    assert same==old # one coherent source cut, not a mixture
    current=search(hub)
    expected={"unrelated":["s0000","s0005"],"new_match":["s0196","s0000","s0005"],
              "remove_match":["s0005"],"objection":["s0000","s0005"]}[change]
    assert [r["outcome_id"] for r in current["results"]]==expected
    if change=="objection":assert current["results"][0]["disputed"]

def test_snapshot_cursor_event_boundary_preserved(hub,evidence_data):
    build(hub)
    a=search(hub,"method",limit=1)
    assert a["next_cursor"]
    hub.commit_result(problem_id=evidence_data[1],kind="note",title="unrelated",content="new event",**as_(0))
    with pytest.raises(ConflictError):
        search(hub,"method",limit=1,cursor=a["next_cursor"])

@pytest.mark.parametrize("rebuild",[True,False])
def test_storage_refusal_preserves_source_and_published_index(hub,evidence_data,monkeypatch,rebuild):
    base=build(hub)
    current,gen=r2.published(base)
    old=base.read_bytes()
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET findings='needle' WHERE outcome_id='s0196'")
    usage=r2.storage_usage(base)
    monkeypatch.setattr(r2,"DISK_BUDGET_BYTES",usage["bytes"])
    with closing(hub.db._connect()) as c:
        with pytest.raises(r2.Unavailable,match="INDEX_DISK_BUDGET"):
            r2.refresh(c,rebuild=rebuild)
    assert base.read_bytes()==old and current.exists()
    assert [i["outcome_id"] for i in search(hub)["results"]]==["s0196","s0000","s0005"]
    with hub.db.write_tx() as c:
        assert c.execute("SELECT count(*) FROM strategy_outcomes").fetchone()[0]==197
        c.execute("UPDATE strategy_outcomes SET findings='further research' WHERE outcome_id='s0001'")
    assert r2.storage_usage(base)["bytes"]<=usage["bytes"]+4096

def test_sqlite_page_limit_on_derived_growth(hub,evidence_data,monkeypatch):
    base=build(hub)
    f,gen=r2.published(base)
    with hub.db.write_tx() as c:
        c.execute("UPDATE strategy_outcomes SET findings=? WHERE outcome_id='s0001'",("a"*1000,))
    original=r2.add_block
    def force_growth(d,*args):
        # A synthetic storage probe, not a production index or source write.
        d.execute("CREATE TABLE oversized_probe(x BLOB)")
        d.execute("INSERT INTO oversized_probe VALUES(zeroblob(16*1024*1024))")
        original(d,*args)
    monkeypatch.setattr(r2,"DISK_BUDGET_BYTES",8*1024*1024)
    monkeypatch.setattr(r2,"add_block",force_growth)
    with closing(hub.db._connect()) as c:
        with pytest.raises(r2.Unavailable,match="INDEX_DISK_BUDGET"):
            r2.refresh(c)
    with closing(hub.db._connect()) as c:
        assert c.execute("SELECT count(*) FROM strategy_outcomes").fetchone()[0]==197
    assert r2.storage_usage(base)["bytes"]<=8*1024*1024
    assert base.exists()
