from math_hub.db import HubDatabase

def test_lane_invalidation_uses_review_index(tmp_path):
    path = tmp_path / "hub.db"
    db = HubDatabase(path)
    with db.write_tx() as conn:
        conn.execute("DROP INDEX idx_archive_review_claim")
    db = HubDatabase(path)
    with db.read_tx() as conn:
        assert [r[2] for r in conn.execute("PRAGMA index_info(idx_archive_review_claim)")] == ["review_id", "claim_id"]
        plan = [r[3] for r in conn.execute(
            "EXPLAIN QUERY PLAN SELECT d.archive_id FROM archive_cache_claim_dependencies d "
            "JOIN research_archives a ON a.claim_id=d.claim_id WHERE a.review_id IN (?)", ("example",))]
        assert any("SEARCH a USING COVERING INDEX idx_archive_review_claim" in line for line in plan), plan
