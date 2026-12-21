"""Isolated R3 diagnostic and semantic attachment regressions."""
import pytest
from test_trust_boundary_fix import (hub, as_, _problem, source, formal, sign,
                                     f, r, v4_migration)
from test_v38_scheduling import IDS
from math_hub import scheduling
from math_hub.models import ConflictError


def test_unsigned_stale_source_replaces_verification_lease(hub):
    h = hub
    v4_migration.migrate(h.db)
    dp = _problem(h, "dependency")
    d, _ = formal(h, dp, "dep")
    p = _problem(h, "parent")
    _, _, ar, t = source(h, p, "src", "True", dep=[d+"@1"])
    fc, fa = formal(h, p, "parent")
    submit = dict(archive_id=ar, expected_target_hash=t, formal_claim_id=fc,
                  formal_artifact_id=fa, expected_formal_hash=r.get_lane_target(h,fc,fa)["target_hash"], **as_(0))
    x = f.submit_formalization(h, **submit)["attempt_id"]
    def work(db):
        return next(t for t, _ in scheduling._tasks(h, db, IDS) if t["archive_id"] == ar)
    with h.db.write_tx() as db:
        before = work(db)
        assert before["action"] == "REQUEST_TRUSTED_VERIFICATION"
        assert scheduling._retrievable(h, db, before)
    h.update_claim(claim_id=d, expected_version=1, statement="changed", **as_(0))
    with h.db.write_tx() as db:
        assert not scheduling._retrievable(h, db, before)
        for _ in range(2):
            task = work(db)
            assert task["action"] == "REPAIR_SOURCE_DEPENDENCY" and task["attempt_id"] == x
            assert task["dependency"]["state"] == "STALE"
            assert scheduling._retrievable(h, db, task)
        assert not db.execute("SELECT 1 FROM verification_jobs WHERE claim_id=?", (fc,)).fetchone()
    for att in [f.submit_formalization(h, **submit), f.get_finalization_target(h,ar,attempt_id=x)["selected_attempt"]]:
        assert att["status"] == "WAITING_SOURCE_DEPENDENCY_CERTIFICATION"
        assert att["parent_verification_required"] and not att["parent_proof_retained"]
        assert "evidence_id" not in att and "last_verdict" not in att
        assert "signed" not in att["reason"].lower()
    with pytest.raises(ConflictError,match="Exact formal submission unavailable"):
        h.request_verification(problem_id=p,claim_id=fc,artifact_id=fa,target_declaration="parent",after_attempt_id=x,**as_(0))


def test_direct_bad_attachment_falls_back_only_to_intact_witness(hub):
    h = hub
    v4_migration.migrate(h.db)
    p = _problem(h, "signed")
    d, _ = formal(h, p, "dep")
    ids = []
    for data in ["abc","xyz"]:
        a = h.commit_result(problem_id=p, claim_id=d, kind="lean_proof", title="proof",
            content="theorem dep : True := trivial", attachments=[dict(filename="proof.txt",kind="SOURCE",
            encoding="utf8",content=data)], **as_(0))["artifact_id"]
        sign(h,h.request_verification(problem_id=p,claim_id=d,artifact_id=a,target_declaration="dep",**as_(0))["job_id"])
        ids.append(a)
    with h.db.write_tx() as db:
        pin = dict(db.execute("SELECT version,content_hash AS hash FROM claims WHERE claim_id=?", (d,)).fetchone())
        def state():
            return f._semantic_state(h,db,d,pin,frozenset(),f._Evaluation())["state"]
        assert state()=="TRUSTED"
        for i,a in enumerate(reversed(ids)):
            assert db.execute("UPDATE artifact_attachments SET data=? WHERE artifact_id=?",(b"bad",a)).rowcount == 1
            assert f._trusted(h,db,d,a)
            assert state()==("TRUSTED" if i==0 else "STALE")
