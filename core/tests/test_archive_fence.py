"""Write contention must never publish a superseded archive."""
import pytest
from math_hub import research_cycle as cycle
from math_hub.models import ConflictError
from test_v38_scheduling import archive, hub


def test_concurrent_change_during_snapshot(hub, monkeypatch):
    original = cycle.attachments.snapshot
    reads = []

    def contend(conn, row):
        assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
        reads.append(1)
        with hub.db.write_tx() as other:
            other.execute("UPDATE problems SET title=title || ' revised'")
        return original(conn, row)

    monkeypatch.setattr(cycle.attachments, "snapshot", contend)
    with pytest.raises(ConflictError, match="Stale target"):
        archive(hub, 700)
    assert reads == [1]
    with hub.db.read_tx() as conn:
        assert not conn.execute("SELECT 1 FROM research_archives").fetchone()
        assert not conn.execute("SELECT 1 FROM events WHERE event_type='RESEARCH_ARCHIVED'").fetchone()
