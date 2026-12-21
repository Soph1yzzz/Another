"""The root is depth zero. A path of 96 edges fits all trust gates."""
import pytest
from test_trust_boundary_fix import hub, as_, _problem, f
from math_hub.models import ConflictError
from math_hub.trust_provenance import MAX_DEPENDENCY_DEPTH


def test_depth_96_and_97(hub):
    p = _problem(hub, "depth")
    def make(deps):
        return hub.propose_claim(problem_id=p, title="node", statement="True",
                                 dependencies=deps, **as_(0))["claim_id"]
    nodes = [make([])]
    for _ in range(96):
        nodes.append(make([nodes[-1]]))
    assert MAX_DEPENDENCY_DEPTH == f._Evaluation.max_depth == 96
    with hub.db.read_tx() as db:
        snapshot = hub._dependency_snapshot(db, nodes[-1], p)
        assert len(snapshot) == 96
        assert hub._dependency_snapshot(db, nodes[-1], p, budget=f._Evaluation()) == snapshot
        seen = frozenset((cid, 1, snapshot[cid]["hash"]) for cid in nodes[1:-1])
        assert len(seen)==95
        assert f._semantic_state(hub, db, nodes[0], snapshot[nodes[0]], seen, f._Evaluation())["state"]=="NO_SOURCE"
        with pytest.raises(ConflictError, match="depth"):
            f._semantic_state(hub, db, nodes[0], snapshot[nodes[0]], seen|{(nodes[-1],1,"root")}, f._Evaluation())
    for deps in ([nodes[-1]], [nodes[0], nodes[-1]]):
        with pytest.raises(ConflictError, match="depth"):
            make(deps)
    with hub.db.read_tx() as db:
        assert db.execute("SELECT COUNT(*) FROM claims WHERE problem_id=?", (p,)).fetchone()[0]==97
