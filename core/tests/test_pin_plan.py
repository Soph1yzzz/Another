"""Historical pin plans are read-only, not authority to replace a revision."""
import pytest

from math_hub.models import ConflictError
from test_team_audit import h
from test_trust_boundary_fix import hub, as_, _problem, source, formal, f, r


def claim(hub, problem, name, deps=()):
    return hub.propose_claim(problem_id=problem, title=name, statement=name,
                             dependencies=list(deps), **as_(0))["claim_id"]


def test_review_binding_and_formal_gate_survive_repair_plan(hub):
    p = _problem(hub, "transitive")
    leaf = claim(hub, p, "original")
    a = claim(hub, p, "first", [leaf])
    b = claim(hub, p, "second", [a, leaf])
    root, art, archive, digest = source(hub, p, "source", "True", dep=[a, b])
    original = r.get_lane_target(hub, root, art)
    assert "repair_plan" not in original
    hub.update_claim(claim_id=leaf, expected_version=1, statement="original with addendum", **as_(0))
    fc, fa = formal(hub, p, "witness")
    submit = dict(archive_id=archive, expected_target_hash=digest, formal_claim_id=fc,
                  formal_artifact_id=fa, expected_formal_hash=r.get_lane_target(hub,fc,fa)["target_hash"], **as_(0))
    with hub.db.read_tx() as conn:
        before = conn.execute("pragma data_version").fetchone()[0]
        read = r.get_lane_target(hub, root, art)
        assert read["target_hash"] == digest and read["target"] == original["target"]
        plan = read["repair_plan"]
        assert f.get_finalization_target(hub, archive)["repair_plan"] == plan
        assert plan["advisory_only"] and plan["first_layer_count"] == 1
        assert [(x["source"],x["layer"]) for x in plan["steps"]] == [
            (a+"@1",1), (b+"@1",2), (root+"@1",3)]
        assert plan["steps"][1]["waits_for"] == [a+"@1"]
        assert plan["steps"][1]["compare"] == [dict(pinned=leaf+"@1",current=leaf+"@2")]
        assert conn.execute("pragma data_version").fetchone()[0] == before
    with pytest.raises(ConflictError, match="Source pin is stale"):
        f.submit_formalization(hub, **submit)
    # Re-read after each explicit revision. The old path through a@1 must
    # not suggest editing a historical revision that is already superseded.
    hub.update_claim(claim_id=a, expected_version=1, dependencies=[leaf+"@2"], **as_(0))
    plan = r.get_lane_target(hub,root,art)["repair_plan"]
    assert [s["source"] for s in plan["steps"]] == [b+"@1",root+"@1"]
    assert plan["steps"][0]["compare_count"] == 2
    hub.update_claim(claim_id=b, expected_version=1, dependencies=[a+"@2",leaf+"@2"], **as_(0))
    plan = r.get_lane_target(hub,root,art)["repair_plan"]
    assert plan["affected_count"] == 1 and plan["steps"][0]["source"] == root+"@1"
    hub.update_claim(claim_id=root,expected_version=1,dependencies=[a+"@2",b+"@2"],**as_(0))
    with pytest.raises(ConflictError):
        f.submit_formalization(hub, **submit)
    new = hub.commit_result(problem_id=p,claim_id=root,expected_claim_version=2,kind="proof",title="source",content="True",**as_(0))
    fixed = r.get_lane_target(hub,root,new["artifact_id"])
    assert "repair_plan" not in fixed and fixed["target_hash"] != digest
    assert f.get_finalization_target(hub,archive)["status"] == "BLOCKED_OR_STALE"


def test_plan_pages_cover_memoized_edges_and_omit_clean_branches(h,monkeypatch):
    from math_hub import mcp_server
    monkeypatch.setattr(mcp_server, "_mode", lambda svc: True)
    svc, ids, work, p = h
    def make(title, deps):
        return work(0,"propose_claim",problem_id=p,title=title,statement=title,
                    dependencies=deps)["claim_id"]
    leaf = make("leaf", [])
    parents = [make(str(i),[leaf]) for i in range(18)]
    refs = [*parents,make("unrelated",[]),parents[0]]
    root = make("top",refs)
    art = work(0,"commit_result",problem_id=p,claim_id=root,kind="proof",title="top",
               content="text",idempotency_key="write")["artifact_id"]
    work(0,"update_claim",claim_id=leaf,expected_version=1,statement="new")
    def page(offset):
        return work(1,"get_lane_target",claim_id=root,artifact_id=art,
                    compact_content=True,repair_offset=offset)["repair_plan"]
    first = page(0)
    last = page(first["next_offset"])
    steps = first["steps"] + last["steps"]
    assert last["next_offset"] is None and first["next_offset"] == 16
    assert first["first_layer_count"] == 18 and first["affected_count"] == 19
    assert [x["source"] for x in steps] == [k+"@1" for k in sorted(parents)+[root]]
    assert steps[-1]["waits_for_count"] == 18 and len(steps[-1]["waits_for"]) == 4
    for invalid in (True,-1,4096,1.5):
        with pytest.raises(ValueError):
            page(invalid)
    pre = work(0,"get_research_identity",check_dependencies={"problem_id":p,"dependencies":refs})
    assert pre["dependency_check"]["repair_plan"]["steps"] == first["steps"]
    assert pre["dependency_check"]["stale_edge_count"] == 18


def test_hidden_stale_subtree_and_shared_live_route(hub):
    p = _problem(hub,"alternate path")
    old = claim(hub,p,"old")
    shared = claim(hub,p,"shared",[old])
    cut = claim(hub,p,"cut",[shared])
    hub.update_claim(claim_id=old,expected_version=1,statement="new",**as_(0))
    hub.update_claim(claim_id=cut,expected_version=1,dependencies=[],**as_(0))
    with hub.db.read_tx() as db:
        def plan(deps):
            stats={}
            hub._dependency_snapshot(db,None,p,proposed=deps,stats=stats)
            return stats["repair_plan"]["steps"]
        assert [s["source"] for s in plan([cut+"@1"])] == [None]
        for refs in ([cut+"@1",shared+"@1"],[shared+"@1",cut+"@1"]):
            assert [s["source"] for s in plan(refs)] == [shared+"@1",None]


def test_plan_is_iterative_at_graph_limit(hub):
    import json
    import sqlite3
    from contextlib import closing
    from math_hub.trust_provenance import MAX_DEPENDENCY_NODES

    n = MAX_DEPENDENCY_NODES
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE claims(claim_id TEXT PRIMARY KEY,version,content_hash,dependencies_json,problem_id)")
        db.executemany("INSERT INTO claims VALUES (?,1,'h',?,'p')",
                       ((str(i),json.dumps([f"{i-1}@1"] if i else [])) for i in range(n)))
        db.execute("CREATE TABLE claim_revisions AS SELECT * FROM claims")
        db.execute("CREATE INDEX by_id ON claim_revisions(claim_id)")
        db.execute("UPDATE claims SET version=2,content_hash='changed' WHERE claim_id='0'")
        db.execute("INSERT INTO claim_revisions SELECT * FROM claims WHERE claim_id='0'")
        stats = {}
        hub._dependency_snapshot(db,str(n-1),"p",stats=stats,repair_offset=n-2)
        plan = stats["repair_plan"]
        assert plan["affected_count"] == plan["layer_count"] == n-1
        assert plan["first_layer_count"] == 1 and plan["next_offset"] is None
        assert [x["source"] for x in plan["steps"]] == [f"{n-1}@1"]
