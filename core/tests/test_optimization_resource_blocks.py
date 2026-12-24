"""Structured resource reports only affect advisory order, not eligibility."""
from datetime import datetime,timezone,timedelta
import pytest
from math_hub import scheduling as s, v4_trials as trials, v4_migration, another
from test_v38_scheduling import hub, archive, assign, as_, IDS


@pytest.mark.parametrize("workers,different,expected",[((0,1),False,True),((0,2),False,False),((0,1),True,False)])
def test_exact_resource_blocks_are_soft_and_expire(hub,monkeypatch,workers,different,expected):
    p,aid,_=archive(hub,201)
    v4_migration.migrate(hub.db)
    monkeypatch.setenv("MATH_HUB_TEAM_MODE","1")
    # Use real trial attribution and outcome recording, not hand-written evidence.
    key=None
    for seq,i in enumerate(workers):
        task=assign(hub,i)
        assert task["archive_id"]==aid
        with hub.db.read_tx() as c:
            row=c.execute("SELECT * FROM v4_trial WHERE actor_id=? AND state='ACTIVE'",(IDS[i],)).fetchone()
            ref=trials.ref_of(row)
            key=row["task_key"]
        a=hub.commit_result(problem_id=p,kind="note",title="resource limit",content="local memory unavailable",trial_ref=ref,**as_(i))
        with hub.db.read_tx() as c:
            artifact=c.execute("SELECT * FROM artifacts WHERE artifact_id=?",(a["artifact_id"],)).fetchone()
        scope=dict(schema_version=1,kind="RESOURCE",subject=dict(problem_id=p,artifact_id=a["artifact_id"],artifact_hash=artifact["content_hash"]),
                   assumptions={"known":not (different and seq==1)},method={"name":"finite enumeration"},domain={"type":"finite"},
                   env={"profile":"test"},limits={"memory_mb":4096},basis={"observed":"memory limit"},
                   revisit={"condition":"more memory"})
        another.record_strategy_outcome(hub,artifact_id=a["artifact_id"],strategy="finite enumeration",outcome="INCONCLUSIVE",findings="memory limit",limitations="not mathematical evidence",transferable="retry later",idempotency_key="block"+str(i),scope=scope,trial_ref=ref,close_as="blocked",**as_(i))
        with hub.db.read_tx() as c:
            assert ((aid,key) in s.recent_resource_blocks(c,datetime.now(timezone.utc)))==(expected and seq==1)
    # With only this target available, another eligible worker can still work.
    assert assign(hub,3)["archive_id"]==aid
    with hub.db.read_tx() as c:
        assert s.recent_resource_blocks(c,datetime.now(timezone.utc)+timedelta(minutes=11))==set()
        if expected:
            first, last = (datetime.fromisoformat(x) for x in c.execute(
                "SELECT min(closed_at), max(closed_at) FROM v4_trial WHERE state='BLOCKED'").fetchone())
            tick = timedelta(microseconds=1)
            assert s.recent_resource_blocks(c, last-tick) == set()
            assert s.recent_resource_blocks(c, last) == {(aid, key)}
            assert s.recent_resource_blocks(c, first+timedelta(minutes=10)) == {(aid, key)}
            assert s.recent_resource_blocks(c, first+timedelta(minutes=10)+tick) == set()
