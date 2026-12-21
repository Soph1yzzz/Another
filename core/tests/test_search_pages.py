"""Compare both search plans against the unoptimized literal query."""
from math_hub import another, literal_index
from test_v38_scheduling import hub, as_


def test_large_candidate_pages_and_direct_search(hub, tmp_path, monkeypatch):
    pids = []
    for i in range(2):
        pid = hub.register_problem(title=f"Problem {i}", original_statement=f"test {i}", source_ref="test",
                                   idempotency_key=f"p{i}", **as_(0))["problem_id"]
        pids.append(pid)
        hub.propose_claim(problem_id=pid, title="needle", statement="17", **as_(0))
        hub.commit_result(problem_id=pid, title="needle 17", content="title only", kind="proof", **as_(0))

    with hub.db.write_tx() as conn:
        fields = [r[1] for r in conn.execute("PRAGMA table_info(artifacts)")]
        row = dict(conn.execute("SELECT * FROM artifacts LIMIT 1").fetchone())
        from hashlib import sha256
        for i in range(1200):
            body = f"Needle 17 row {i}" if i < 540 else f"filler row {i}"
            row.update(artifact_id=f"test_{i:04}", problem_id=pids[i % 2], title="row",
                       content=body, content_hash=sha256(body.encode()).hexdigest())
            conn.execute("INSERT INTO artifacts VALUES (" + ",".join("?" for _ in fields) + ")",
                         tuple(row[k] for k in fields))
    raw = tmp_path / "index.tmp"
    with hub.db.read_tx() as conn:
        digest = literal_index.build(conn, raw)
    raw.rename(tmp_path / (digest + ".sqlite"))
    original = literal_index.candidates
    expected = []

    def compare(conn, sql, params, query):
        expected.append([dict(r) for r in conn.execute(sql, params)])
        plan = original(conn, sql, params, query, tmp_path)
        if query == "needle":
            assert "json_each" in plan[0]
        else:
            assert plan[0] == sql
        return plan

    monkeypatch.setattr(literal_index, "candidates", compare)
    for pid in (*pids, None):
        for q in ("needle", "17", "row"):
            for offset in (0, 7, 268, 539):
                result = another.search_research_knowledge(hub, query=q, problem_id=pid, limit=7, offset=offset)
                assert result["results"] == expected.pop()
        result = another.search_research_knowledge(hub, query="needle", problem_id=pid, titles_only=True)
        assert len(result["results"]) == (2 if pid is None else 1)
