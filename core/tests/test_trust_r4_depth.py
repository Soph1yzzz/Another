"""The root is depth zero. Bound total work, not proof-chain length."""
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_trust_boundary_fix import hub, as_, _problem, f
from test_team_audit import h
from math_hub.models import ConflictError
from math_hub.service import ResearchHubService
from math_hub.trust_provenance import MAX_DEPENDENCY_NODES, MAX_DEPENDENCY_EDGES


def test_depth_96_and_97(hub):
    p = _problem(hub, "depth")
    def make(deps):
        return hub.propose_claim(problem_id=p, title="node", statement="True",
                                 dependencies=deps, **as_(0))["claim_id"]
    nodes = [make([])]
    for _ in range(96):
        nodes.append(make([nodes[-1]]))
    for deps in ([nodes[-1]], [nodes[0], nodes[-1]]):
        root = make(deps)
        with hub.db.read_tx() as db:
            stats = {}
            snapshot = hub._dependency_snapshot(db, root, p, stats=stats)
            assert len(snapshot) == stats["depth"] == 97
            assert hub._dependency_snapshot(db, root, p, budget=f._Evaluation()) == snapshot
            seen = frozenset((cid, 1, snapshot[cid]["hash"]) for cid in nodes[1:])
            w = f._Evaluation()
            assert f._semantic_state(hub, db, nodes[0], snapshot[nodes[0]], seen, w)["state"] == "NO_SOURCE"
            # Cycle checks take precedence even on an otherwise valid cache hit.
            with pytest.raises(ConflictError, match="Cyclic"):
                f._semantic_state(hub, db, nodes[0], snapshot[nodes[0]],
                                  seen | {(nodes[0], 1, snapshot[nodes[0]]["hash"])}, w)


def test_graph_size_and_cycle_limits():
    svc = ResearchHubService(None, verifier_secret=b"synthetic")
    n = MAX_DEPENDENCY_NODES
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE claims(claim_id TEXT PRIMARY KEY,version,content_hash,dependencies_json,problem_id)")
        db.executemany("INSERT INTO claims VALUES (?,1,'h',?,'p')",
                       ((str(i), '["%s@1"]' % (i-1) if i else "[]") for i in range(n)))
        db.execute("CREATE TABLE claim_revisions AS SELECT * FROM claims")
        db.execute("CREATE INDEX by_id ON claim_revisions(claim_id)")
        def walk(refs, **kw):
            return svc._dependency_snapshot(db, None, "p", proposed=refs, **kw)
        st = {}
        assert len(walk([f"{n-2}@1"], stats=st)) == st["depth"] == n-1
        with pytest.raises(ConflictError, match="node budget"):
            walk([f"{n-1}@1"])
        with pytest.raises(ConflictError, match="edge budget"):
            walk(["0@1"] * (MAX_DEPENDENCY_EDGES+1))
        db.execute("""UPDATE claim_revisions SET dependencies_json='["2@1"]' WHERE claim_id='0'""")
        with pytest.raises(ConflictError, match="Cyclic"):
            walk(["2@1"])


def test_long_kernel_and_semantic_paths(monkeypatch):
    # Model one child per frame to isolate stack depth from transitive graph work.
    n = 1200
    svc = SimpleNamespace(
        _dependency_snapshot=lambda db,i,p,**kw: [i-1] if i else [],
        _format_evidence=lambda *a,**kw: {"effective_verdict":"FORMAL_VERIFIED"})
    monkeypatch.setattr(f, "current_profile", lambda x: True)
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE claims(claim_id INTEGER PRIMARY KEY,problem_id,formal_status,version)")
        db.executemany("INSERT INTO claims VALUES (?,'p','FORMAL_VERIFIED',1)", ((i,) for i in range(n)))
        db.execute("""CREATE TABLE verification_evidence AS SELECT claim_id,1 claim_version,
                   'a' artifact_id,4 policy_version,'[]' unauthorized_axioms_json,
                   'profile' toolchain_version,1 created_at FROM claims""")
        db.execute("CREATE INDEX by_claim ON verification_evidence(claim_id)")
        assert f._trusted(svc, db, n-1)
        db.execute("UPDATE claims SET formal_status='UNFORMALIZED' WHERE claim_id=0")
        assert not f._trusted(svc, db, n-1)
        def source(svc, db, i, expected, seen, work):
            if i:
                return (yield f._semantic_steps(svc, db, i-1, expected, seen, work))
            return {"state":"PENDING"}
        monkeypatch.setattr(f, "_resolve_source", source)
        pin = {"version":1, "hash":"h"}
        w = f._Evaluation()
        assert f._semantic_state(svc, db, n-1, pin, set(), w)["state"] == "PENDING"
        assert len(w.semantic) == n
        w = f._Evaluation()
        w.remaining = 100
        with pytest.raises(ConflictError, match="work limit"):
            f._semantic_state(svc, db, n-1, pin, set(), w)
        assert not w.semantic


def test_preflight_reports_historical_edges_without_repinning(h, monkeypatch):
    from math_hub import mcp_server
    monkeypatch.setattr(mcp_server, "_mode", lambda svc: True)
    svc, ids, work, p = h
    def make(title, deps):
        return work(0, "propose_claim", problem_id=p, title=title, statement=title,
                    dependencies=deps)["claim_id"]
    a = make("first", [])
    b = make("second", [a])
    work(0, "update_claim", claim_id=a, expected_version=1, statement="revised")
    def check(deps):
        return work(0, "get_research_identity",
                    check_dependencies=dict(problem_id=p, dependencies=deps))["dependency_check"]
    with svc.db.read_tx() as db:
        before = db.execute("pragma data_version").fetchone()[0]
        result = check([b, a+"@1"])
        assert result["status"] == "STALE_PINS"
        assert result["stale_pin_count"] == 1 and result["stale_edge_count"] == 2
        assert result["stale_edges"] == [
            dict(pinned=a+"@1", current=a+"@2", via=via) for via in (b+"@1", None)]
        assert result["pinned"] == [b+"@1", a+"@1"]
        assert check([a])["status"] == "VALID_AT_READ"
        assert len(check([a+"@1"] * 17)["stale_edges"]) == 16
        with pytest.raises(ConflictError, match="Conflicting dependency revisions"):
            check([b,a])
        assert before == db.execute("pragma data_version").fetchone()[0]
