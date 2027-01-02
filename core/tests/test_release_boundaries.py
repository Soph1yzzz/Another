"""Small synthetic checks for operator decisions, worker copies and Next admission."""
from types import SimpleNamespace
import sqlite3
import time

import pytest

from math_hub import next_admission, next_window, request_copy, trust_evaluation
from math_hub.models import ConflictError


def test_objection_responses_require_the_current_snapshot_and_full_coverage():
    issues = [dict(id="q1", level="F1", event_id=3), dict(id="q2", level="F2", event_id=8)]
    snapshot = trust_evaluation.snapshot(issues)
    responses = [dict(first=1, last=2, finding="Both objections resolved by the new premise.")]
    assert trust_evaluation.answer(issues, snapshot, responses)["objection_set"] == snapshot
    with pytest.raises(ConflictError):
        trust_evaluation.answer(issues, snapshot, [dict(responses[0], last=1)])
    changed = [dict(issues[0], id="replaced"), issues[1]]
    with pytest.raises(ConflictError):
        trust_evaluation.answer(changed, snapshot, responses)
    assert not trust_evaluation.decision(unknown="incomplete evidence").allowed


def test_private_copies_require_the_original_store_and_seal(tmp_path, monkeypatch):
    db = SimpleNamespace(db_path=tmp_path / "synthetic.db")
    db.db_path.touch()
    monkeypatch.delenv(request_copy.SETTING, raising=False)
    assert not request_copy.ready(db)
    seal = request_copy.provision_store(db)
    monkeypatch.setenv(request_copy.SETTING, seal)
    assert request_copy.ready(db)
    monkeypatch.setenv(request_copy.SETTING, "00" * 32)
    assert not request_copy.ready(db)
    other = SimpleNamespace(db_path=tmp_path / "different.db")
    other.db_path.touch()
    request_copy.location(db).rename(request_copy.location(other))
    monkeypatch.setenv(request_copy.SETTING, seal)
    assert not request_copy.ready(other)


def test_next_deadline_can_only_shorten_the_transport_window(monkeypatch):
    monkeypatch.setattr(next_window.time, "time", lambda: 100)
    start = time.monotonic()
    with next_window.ingress({"another/next_until_ms": 120000}):
        window = next_window.Window(start)
        assert start + 20 <= window.end < start + 21
        assert window.deadline < window.end
    with next_window.ingress({"another/next_until_ms": 500000}):
        assert next_window.Window(start).end < start + 61
    with pytest.raises(ConflictError):
        with next_window.ingress({"another/next_until_ms": 99999}):
            pytest.fail("Expired work was admitted")


def test_next_slot_reopens_after_exception(tmp_path):
    db = SimpleNamespace(db_path=tmp_path / "synthetic.db")
    sqlite3.connect(db.db_path).close()
    with pytest.raises(RuntimeError):
        with next_admission.slot(db, time.monotonic() + 2):
            raise RuntimeError("interrupted read")
    with next_admission.slot(db, time.monotonic() + 2):
        pass
