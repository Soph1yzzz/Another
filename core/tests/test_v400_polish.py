"""D2 transport and pagination regressions. Disposable databases only."""
import hashlib
import json
import pytest
from math_hub import mcp_server as m, another, v4_graph as g, v4_migration as migration
from math_hub.models import ConflictError
from test_v400_d2_audit import hub, as_, _scope, _problem, IDS, utc_now


def test_digest_of_published_catalog(monkeypatch):
    monkeypatch.setenv("MATH_HUB_REQUIRE_WORKER", "1")
    for migrated, count in [(False, 83), (True, 84)]:
        tools = m.tool_catalog(migrated)
        assert len(tools) == count
        raw = json.dumps(tools, sort_keys=True, separators=(",", ":")).encode()
        assert m._capabilities(migrated)["features"]["catalog_digest"] == hashlib.sha256(raw).hexdigest()


def test_stdio_compact_lossless(capsys):
    value = {"unicode": "日本語 ∀ 𝔽\n a  b", "numbers": [2**60+1, 1.2345678901234567, -0.0], "flags": [True, False, None]}
    m._send(value)
    line = capsys.readouterr().out
    assert json.loads(line) == value
    assert line == json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"


@pytest.fixture
def pages(hub):
    p = _problem(hub)
    migration.migrate(hub.db)
    changes = [dict(op="goal_revision", local_id="G", statement="G", scope=_scope())]
    changes += [dict(op="route_revision", local_id=f"r{i}", parent={"local_id":"G"}, rule_kind="DIRECT",
                     inference=dict(schema_version=1, explanation="x"*2000, unmet_conditions=[]), inputs=[]) for i in range(11)]
    plan = g.record_research_plan(hub, p, "plan", changes, **as_(0))["results"]
    return p, dict(goal_id=plan["G"]["goal_id"], rev=1), dict(route_id=plan["r0"]["route_id"], rev=1)


def test_route_with_parent(hub, pages):
    p, parent, route = pages
    single = g.graph_view(hub, p, dict(route_ref=route))
    assert g.graph_view(hub, p, dict(goal_ref=parent, route_ref=route)) == single
    with pytest.raises(ConflictError):
        g.graph_view(hub, p, dict(goal_ref=dict(parent,rev=2), route_ref=route))


def test_cursor_offset_switch(hub, pages):
    p, parent, _ = pages
    q = dict(goal_ref=parent)
    a = g.graph_view(hub,p,q,limit=4)
    b = g.graph_view(hub,p,dict(q,cursor=a["next_cursor"]),limit=4)
    assert b["next_offset"] == 8
    legacy = g._decode_cursor(a["next_cursor"])
    del legacy["offset"]
    old = g.graph_view(hub,p,dict(q,cursor=g._encode_cursor(legacy)),limit=4)
    assert old["records"] == b["records"] and old["next_offset"] is None
    c = g.graph_view(hub,p,q,limit=4,offset=b["next_offset"])
    assert len({r["route_id"] for page in (a,b,c) for r in page["records"][0]["routes"]}) == 11
    assert not c["has_more"]
    graph = g.graph_view(hub,p,{},limit=1)
    assert graph["next_offset"] is None
    g.record_research_plan(hub,p,"extra",[
        dict(op="goal_revision",local_id=f"g{i}",statement="extra",scope=_scope()) for i in range(3)
    ],**as_(0))
    x = g.graph_view(hub,p,{},limit=1)
    y = g.graph_view(hub,p,{"cursor":x["next_cursor"]},limit=1)
    assert y["next_offset"] == 2
    assert g.graph_view(hub,p,{},limit=1,offset=2)["records"] == g.graph_view(
        hub,p,{"cursor":y["next_cursor"]},limit=1)["records"]


def test_ref_is_truncated(hub, pages):
    p, parent, _ = pages
    a = g.graph_view(hub,p,dict(goal_ref=parent),limit=4)
    assert a["records"][0]["truncated_to_ref"] and a["truncated"]
    assert len(json.dumps(a).encode()) <= 8192


def test_search_cursor_beyond_manual_limit(hub):
    p = _problem(hub)
    migration.migrate(hub.db)
    a = hub.commit_result(problem_id=p,title="a",content="a",kind="note",**as_(0))
    with hub.db.write_tx() as c:
        c.execute("""WITH RECURSIVE seq(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM seq WHERE i<100003)
            INSERT INTO strategy_outcomes SELECT 's'||i,?,?,?,'needle','FAILED','none','none','yes',?,? FROM seq""",
            (p,a["artifact_id"],a["content_hash"],IDS[0],utc_now()))
    def search(**kwargs):
        return another.search_research_knowledge(hub,query="needle",problem_id=p,view="evidence",limit=1,**kwargs)
    with pytest.raises(ValueError):
        search(offset=100001)
    a = search(offset=100000)
    b = search(cursor=a["next_cursor"])
    c = search(cursor=b["next_cursor"])
    assert len({x["results"][0]["outcome_id"] for x in (a,b,c)}) == 3
    assert c["next_cursor"] is None
    legacy = g._decode_cursor(a["next_cursor"])
    del legacy["last_key"]
    legacy["offset"] = 100001
    assert search(cursor=g._encode_cursor(legacy))["results"] == b["results"]
    migration.set_mode(hub.db,"READ_ONLY")
    with pytest.raises(ConflictError):
        search(cursor=a["next_cursor"])


def test_composition_cursor_ties_and_filtered_rows(hub):
    p = _problem(hub)
    migration.migrate(hub.db)
    ids = []
    for i in range(6):
        claim = hub.propose_claim(problem_id=p,title=f"lemma{i}",statement=f"lemma{i}",
                                  formal_statement=f"theorem t{i} : True",**as_(i%2))
        art = hub.commit_result(problem_id=p,claim_id=claim["claim_id"],kind="lean_proof",
                                title=f"lemma{i}",content=f"theorem t{i} : True := trivial",**as_(i%2))
        if i%2 == 0:
            ids.append(art["artifact_id"])
    with hub.db.write_tx() as c:
        c.execute("UPDATE artifacts SET created_at=? WHERE problem_id=?",(utc_now(),p))
    found, cursor = [], None
    for _ in range(6):
        page = another.search_research_knowledge(hub,query="lemma",problem_id=p,view="composition",
            limit=1,scope={"mine_only":True},actor_id=IDS[0],cursor=cursor)
        found += [row["artifact_id"] for row in page["results"]]
        cursor = page["next_cursor"]
        if not page["has_more"]:
            break
        assert cursor
    assert found == sorted(ids) and cursor is None
