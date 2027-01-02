"""State, change-feed, artifact and revision views for the hub service."""
from __future__ import annotations

import json
from typing import Any

from .models import ConflictError, NotFoundError


class ServiceReads:
    def list_problems(self) -> list[dict[str, Any]]:
        with self.db.read_tx() as conn:
            rows = conn.execute(
                """
                SELECT problem_id, version, title, progress_status, solved_claim_id,
                       novelty_status, publication_status, budget_limit, budget_reserved, budget_spent, updated_at,
                         CASE WHEN EXISTS(SELECT 1 FROM audit_targets a WHERE a.problem_id=problems.problem_id) THEN 'ADVERSARIAL_AUDIT' ELSE 'DISCOVERY' END AS research_mode
                FROM problems ORDER BY updated_at DESC
                """
            ).fetchall()
            return [{**dict(r), "budget_enforced": False, "decision_validity":"UNCHECKED",
                     "recorded_publication_status":r["publication_status"],"recorded_solved_claim_id":r["solved_claim_id"],
                     "publication_status":"INTERNAL","solved_claim_id":None} for r in rows]

    def read_state(self, problem_id: str, *, compact: bool = True,
                   claim_limit: int | None = None, claim_offset: int = 0,
                   expected_event_id: int | None = None) -> dict[str, Any]:
        from .trust_decisions import inspect
        paged = claim_limit is not None
        if (type(claim_offset) is not int or not 0 <= claim_offset < 2**63
                or (paged and (type(claim_limit) is not int or not 1 <= claim_limit <= 200))
                or (expected_event_id is not None and (type(expected_event_id) is not int or expected_event_id < 0))
                or (claim_offset and (not paged or expected_event_id is None))):
            raise ValueError("Invalid claim page or missing expected_event_id")
        suffix = " LIMIT ? OFFSET ?" if paged else ""
        params = (problem_id, claim_limit+1, claim_offset) if paged else (problem_id,)
        with self.db.read_tx() as conn:
            prob = conn.execute(
                "SELECT * FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")

            solve=inspect(self,conn,problem_id,"solve")[0] if prob["solved_claim_id"] else None
            publish=inspect(self,conn,problem_id,"publish")[0] if prob["publication_status"]=="APPROVED" else None
            branches = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM branches WHERE problem_id = ? ORDER BY created_at ASC",
                    (problem_id,),
                ).fetchall()
            ]
            if compact:
                claim_views = [
                    {
                        "claim_id": r[0],
                        "version": r[1],
                        "branch_id": r[2],
                        "title": r[3],
                        "math_result_kind": r[4],
                        "formal_status": r[5],
                        "alignment_status": r[6],
                        "dependencies": [] if r[7]=="[]" else json.loads(r[7]),
                        "actor_id": r[8],
                    }
                    for r in conn.execute(
                        "SELECT claim_id,version,branch_id,title,math_result_kind,formal_status,"
                        "alignment_status,dependencies_json,actor_id FROM claims "
                        "WHERE problem_id = ? ORDER BY updated_at DESC, rowid ASC" + suffix, params
                    )
                ]
            else:
                claim_views = [dict(r) for r in conn.execute(
                    "SELECT * FROM claims WHERE problem_id = ? ORDER BY updated_at DESC, rowid ASC" + suffix, params,
                )]
            leases = [
                dict(r)
                for r in conn.execute(
                    "SELECT lease_id, work_key, actor_id, session_id, fencing_token, budget_reserved, status, expires_at FROM work_leases WHERE problem_id = ? AND status IN ('ACTIVE', 'EXPIRED') ORDER BY updated_at DESC, rowid ASC LIMIT 20",
                    (problem_id,),
                ).fetchall()
            ]
            latest_event = conn.execute(
                "SELECT COALESCE(MAX(event_id), 0) AS max_id FROM events WHERE problem_id = ?",
                (problem_id,),
            ).fetchone()["max_id"]
            if expected_event_id is not None and expected_event_id != latest_event:
                raise ConflictError("Problem event head changed. Restart browsing.")
            page = {}
            if paged:
                more = len(claim_views) > claim_limit
                page["claim_page"] = {"offset": claim_offset, "limit": claim_limit,
                                      "next_offset": claim_offset+claim_limit if more else None,
                                      "event_id": int(latest_event), "live_view": True}
                claim_views = claim_views[:claim_limit]

            return {
                **page,
                "problem": {
                    "problem_id": prob["problem_id"],
                    "research_mode": "ADVERSARIAL_AUDIT" if conn.execute("SELECT 1 FROM audit_targets WHERE problem_id=?",(problem_id,)).fetchone() else "DISCOVERY",
                    "version": prob["version"],
                    "title": prob["title"],
                    "source_ref": prob["source_ref"],
                    "original_statement": prob["original_statement"],
                    "goal": prob["goal"],
                    "assumptions": json.loads(prob["assumptions_json"]),
                    "allowed_axioms": json.loads(prob["allowed_axioms_json"]),
                    "progress_status": prob["progress_status"],
                    "solved_claim_id": prob["solved_claim_id"] if solve and solve.allowed else None,
                    "recorded_solved_claim_id":prob["solved_claim_id"],
                    "solution_validity":solve.verdict if solve else "NONE",
                    "solution_check":solve.reason if solve else "NONE",
                    "novelty_status": prob["novelty_status"],
                    "publication_status": prob["publication_status"] if publish and publish.allowed else "INTERNAL",
                    "recorded_publication_status":prob["publication_status"],
                    "publication_validity":publish.verdict if publish else "NONE",
                    "publication_check":publish.reason if publish else "NONE",
                    "budget": {
                        "enforced": False,
                        "mode": "ACCOUNTING_ONLY",
                        "available_is_informational": True,
                        "limit": prob["budget_limit"],
                        "reserved": prob["budget_reserved"],
                        "spent": prob["budget_spent"],
                        "available": max(
                            0.0, prob["budget_limit"] - prob["budget_reserved"] - prob["budget_spent"]
                        ),
                    },
                },
                "latest_event_id": int(latest_event),
                "branches": branches,
                "claims": claim_views,
                "leases": leases,
            }

    def read_changes(
        self, problem_id: str, *, since_event_id: int = 0, limit: int = 100
    ) -> dict[str, Any]:
        with self.db.read_tx() as conn:
            rows = conn.execute(
                """
                SELECT event_id, entity_type, entity_id, event_type, payload_json, actor_id, session_id, created_at
                FROM events
                WHERE problem_id = ? AND event_id > ?
                ORDER BY event_id ASC
                LIMIT ?
                """,
                (problem_id, int(since_event_id), max(1,min(500,int(limit)))),
            ).fetchall()
            events = []
            last_id = int(since_event_id)
            for r in rows:
                last_id = int(r["event_id"])
                if r["event_type"]=="FORMAL_ALIGNMENT_REVIEWED" and json.loads(r["payload_json"]).get("verdict")!="REJECT":
                    events.append(dict(event_id=last_id,entity_type="finalization",entity_id=None,
                        event_type="REVIEW_RECORDED",payload={},actor_id=None,session_id=None,created_at=r["created_at"]))
                    continue
                events.append(
                    {
                        "event_id": last_id,
                        "entity_type": r["entity_type"],
                        "entity_id": r["entity_id"],
                        "event_type": r["event_type"],
                        "payload": json.loads(r["payload_json"]),
                        "actor_id": r["actor_id"],
                        "session_id": r["session_id"],
                        "created_at": r["created_at"],
                    }
                )
            return {"problem_id": problem_id, "last_event_id": last_id, "events": events}

    def compare_branches(
        self, problem_id: str, branch_a: str, branch_b: str
    ) -> dict[str, Any]:
        with self.db.read_tx() as conn:
            def _load(bid: str) -> dict[str, Any]:
                b = conn.execute(
                    "SELECT * FROM branches WHERE problem_id = ? AND branch_id = ?",
                    (problem_id, bid),
                ).fetchone()
                if b is None:
                    raise NotFoundError(f"Branch not found: {bid}")
                cs = [
                    dict(c)
                    for c in conn.execute(
                        "SELECT claim_id, version, title, formal_status, alignment_status, actor_id FROM claims WHERE branch_id = ?",
                        (bid,),
                    ).fetchall()
                ]
                return {"branch": dict(b), "claims": cs}

            return {"branch_a": _load(branch_a), "branch_b": _load(branch_b)}

    def list_incomplete_work(self, problem_id: str) -> dict[str, Any]:
        with self._state_tx(problem_id) as (conn,write):
            if write: self._reap_expired_leases(conn, problem_id)
            leases = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM work_leases WHERE problem_id = ? AND status IN ('ACTIVE', 'EXPIRED') ORDER BY updated_at DESC",
                    (problem_id,),
                ).fetchall()
            ]
            jobs = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM verification_jobs WHERE problem_id = ? AND status IN ('QUEUED', 'RUNNING') ORDER BY created_at ASC",
                    (problem_id,),
                ).fetchall()
            ]
            return {"problem_id": problem_id, "incomplete_leases": leases, "pending_verification_jobs": jobs}

    def list_artifacts(self, problem_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.db.read_tx() as conn:
            # The covering index supplies the exact page order, including tied timestamps.
            rows = conn.execute(
                """SELECT artifact_id, problem_id, claim_id, claim_version, branch_id,
                          kind, title, content_hash, actor_id, created_at
                   FROM artifacts WHERE problem_id=?
                   ORDER BY created_at, artifact_id LIMIT ? OFFSET ?""",
                (problem_id, max(1, min(limit, 200)), max(0, offset)),
            )
            return [dict(row) for row in rows]

    def read_artifact(self, artifact_id: str, offset: int | None = None, limit: int = 12000) -> dict:
        with self.db.read_tx() as conn:
            row = conn.execute("SELECT * FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
            if row is None:
                raise NotFoundError("Artifact not found")
            from .attachments import checked_rows, manifest
            result={**dict(row),"attachments":manifest(checked_rows(conn,row))}
            if offset is not None:
                if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=24000:
                    raise ValueError("Invalid artifact character page")
                body=result["content"]
                if offset>len(body): raise ValueError("Offset beyond artifact")
                result["content"]=body[offset:offset+limit]
                result.update(content_offset=offset,content_total_chars=len(body),
                              next_content_offset=offset+limit if offset+limit<len(body) else None,
                              content_is_page=True)
            return result

    def list_skills(self) -> list[dict]:
        with self.db.read_tx() as conn:
            return [dict(r) for r in conn.execute("SELECT * FROM skills ORDER BY name")]

    def read_skill(self, name: str, version: int | None = None) -> dict:
        with self.db.read_tx() as conn:
            row = conn.execute("SELECT v.* FROM skill_versions v JOIN skills s ON s.skill_id=v.skill_id WHERE s.name=? AND v.version=COALESCE(?,s.active_version)", (name,version)).fetchone()
            if row is None:
                raise NotFoundError("Skill/version not found")
            return dict(row)

    def read_claim_revision(self, claim_id: str, version: int) -> dict:
        with self.db.read_tx() as conn:
            row = conn.execute("SELECT * FROM claim_revisions WHERE claim_id=? AND version=?", (claim_id,version)).fetchone()
            if row is None:
                raise NotFoundError("Claim revision not found")
            return dict(row)
