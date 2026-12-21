"""Core shared research hub service with strict trust and concurrency guarantees."""

from __future__ import annotations

import json
import math
import hmac
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .trust_provenance import MAX_DEPENDENCY_DEPTH
from .db import HubDatabase, canonical_json, sha256_text, utc_now
from .models import (
    AlignmentStatus,
    BudgetExceededError,
    CertificationError,
    ConflictError,
    FormalVerificationStatus,
    LeaseError,
    MathResultKind,
    NotFoundError,
    NoveltyStatus,
    PermissionBoundaryError,
    PublicationStatus,
    ResearchProgress,
    STANDARD_ALLOWED_AXIOMS,
    SkillVersionStatus,
)
from .verifier import load_or_create_verifier_secret, verify_evidence_signature
from .worker_identity import family_of, review_relationship
from .v4_commit_preflight import for_service as composition_preflight


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


class ResearchHubService:
    def __init__(
        self,
        db: HubDatabase,
        *,
        verifier_secret: bytes | None = None,
    ) -> None:
        self.db = db
        self.verifier_secret = verifier_secret or load_or_create_verifier_secret()

    # ------------------------------------------------------------------
    # Internal helpers (idempotency, lease expiry, provenance)
    # ------------------------------------------------------------------
    def _check_idempotency(
        self, conn: sqlite3.Connection, idempotency_key: str | None, operation: str, actor_id: str, request_hash: str
    ) -> dict[str, Any] | None:
        if not idempotency_key:
            return None
        row = conn.execute(
            "SELECT response_json, operation, actor_id FROM idempotency_keys WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row:
            if row["operation"] != operation or row["actor_id"] != actor_id:
                raise ConflictError("Idempotency key belongs to a different operation or actor.")
            stored = json.loads(row["response_json"])
            if stored.get("request_hash") != request_hash:
                raise ConflictError("Idempotency key reused for different or legacy request.")
            return stored["result"]
        return None

    def _save_idempotency(
        self,
        conn: sqlite3.Connection,
        idempotency_key: str | None,
        operation: str,
        actor_id: str,
        response: dict[str, Any],
        request_hash: str,
    ) -> None:
        if not idempotency_key:
            return
        conn.execute(
            """
            INSERT INTO idempotency_keys (idempotency_key, operation, actor_id, response_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (idempotency_key, operation, actor_id, canonical_json({"request_hash": request_hash, "result": response}), utc_now()),
        )

    def _reap_expired_leases(
        self, conn: sqlite3.Connection, problem_id: str, now_iso: str | None = None
    ) -> int:
        now_dt = _parse_iso(now_iso or utc_now())
        rows = conn.execute(
            "SELECT lease_id, budget_reserved, expires_at FROM work_leases WHERE problem_id = ? AND status = 'ACTIVE'",
            (problem_id,),
        ).fetchall()
        reaped = 0
        for row in rows:
            if _parse_iso(row["expires_at"]) <= now_dt:
                conn.execute(
                    "UPDATE work_leases SET status = 'EXPIRED', updated_at = ? WHERE lease_id = ?",
                    (now_dt.isoformat(), row["lease_id"]),
                )
                conn.execute(
                    """
                    UPDATE problems
                    SET budget_reserved = MAX(0.0, budget_reserved - ?), updated_at = ?
                    WHERE problem_id = ?
                    """,
                    (float(row["budget_reserved"]), now_dt.isoformat(), problem_id),
                )
                reaped += 1
        return reaped

    def _require_human(self, conn: sqlite3.Connection, actor_id: str) -> None:
        row = conn.execute(
            "SELECT role FROM actors WHERE actor_id = ?", (actor_id,)
        ).fetchone()
        if row is None or row["role"] != "HUMAN":
            raise PermissionBoundaryError(
                f"Actor {actor_id!r} does not have HUMAN governance authority."
            )

    # ------------------------------------------------------------------
    # Actor registration & problem creation
    # ------------------------------------------------------------------
    def register_actor(
        self,
        *,
        actor_id: str,
        display_name: str,
        role: str,
        auth_token: str,
    ) -> dict[str, Any]:
        if role not in ("AI", "HUMAN", "TRUSTED_VERIFIER"):
            raise ValueError(f"Invalid role: {role}")
        now = utc_now()
        token_hash = sha256_text(auth_token)
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO actors (actor_id, display_name, role, token_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (actor_id, display_name, role, token_hash, now),
            )
        return {"actor_id": actor_id, "display_name": display_name, "role": role}

    def authenticate_actor(self, actor_id: str, auth_token: str) -> dict[str, Any]:
        with self.db.read_tx() as conn:
            return self._authenticate_actor_on(conn, actor_id, auth_token)

    def _authenticate_actor_on(self, conn, actor_id: str, auth_token: str) -> dict[str, Any]:
        """Check current credentials within the caller's read snapshot; never memoize."""
        token_hash = sha256_text(auth_token)
        row = conn.execute(
            "SELECT actor_id, display_name, role, token_hash FROM actors WHERE actor_id = ?",
            (actor_id,),
        ).fetchone()
        if row is None or not hmac.compare_digest(row["token_hash"], token_hash):
            raise PermissionBoundaryError("Invalid actor credentials.")
        return {
            "actor_id": row["actor_id"],
            "display_name": row["display_name"],
            "role": row["role"],
        }

    def create_problem(
        self,
        *,
        title: str,
        original_statement: str,
        human_actor_id: str,
        source_ref: str = "",
        scope: str = "",
        goal: str = "",
        assumptions: list[str] | None = None,
        budget_limit: float = 100.0,
        allowed_axioms: list[str] | None = None,
        problem_id: str | None = None,
    ) -> dict[str, Any]:
        return self._create_problem(
            title=title, original_statement=original_statement,
            actor_id=human_actor_id, session_id="human-cli", role="HUMAN",
            source_ref=source_ref, scope=scope, goal=goal, assumptions=assumptions,
            budget_limit=budget_limit, allowed_axioms=allowed_axioms, problem_id=problem_id,
        )

    def register_problem(
        self, *, title: str, original_statement: str, actor_id: str,
        session_id: str, idempotency_key: str, source_ref: str = "",
        scope: str = "", goal: str = "", assumptions: list[str] | None = None,
        discovery_survey_id: str | None = None,
        direction_id: str | None = None,
    ) -> dict[str, Any]:
        """Register a fresh AI research problem with server-owned policy defaults."""
        if not all(isinstance(s, str) for s in (title, original_statement, source_ref, scope, goal)):
            raise ValueError("Problem text fields must be strings")
        if not title.strip() or not original_statement.strip():
            raise ValueError("Title and original statement must not be empty")
        if assumptions is not None and (not isinstance(assumptions, list) or not all(isinstance(s, str) for s in assumptions)):
            raise ValueError("Assumptions must be a list of strings")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 128:
            raise ValueError("A nonempty idempotency key (maximum 128 characters) is required")
        return self._create_problem(
            title=title, original_statement=original_statement, actor_id=actor_id,
            session_id=session_id, role="AI", source_ref=source_ref, scope=scope,
            goal=goal, assumptions=assumptions, budget_limit=100.0,
            allowed_axioms=None, problem_id=None, idempotency_key=idempotency_key, discovery_survey_id=discovery_survey_id, direction_id=direction_id,
        )

    def _create_problem(
        self, *, title: str, original_statement: str, actor_id: str, session_id: str,
        role: str, source_ref: str, scope: str, goal: str, assumptions: list[str] | None,
        budget_limit: float, allowed_axioms: list[str] | None, problem_id: str | None,
        idempotency_key: str | None = None,
        discovery_survey_id: str | None = None,
        direction_id: str | None = None,
    ) -> dict[str, Any]:
        if not math.isfinite(budget_limit) or budget_limit < 0:
            raise ValueError("Invalid budget limit")
        pid = problem_id or f"prob_{uuid.uuid4().hex[:10]}"
        axioms = sorted(set(allowed_axioms or STANDARD_ALLOWED_AXIOMS))
        now = utc_now()
        with self.db.write_tx() as conn:
            if role == "HUMAN":
                self._require_human(conn, actor_id)
            else:
                actor = conn.execute("SELECT role FROM actors WHERE actor_id = ?", (actor_id,)).fetchone()
                if actor is None or actor["role"] != "AI":
                    raise PermissionBoundaryError("Only an AI actor may register an AI research problem.")
            request_hash = sha256_text(canonical_json({
                "title": title, "original_statement": original_statement, "source_ref": source_ref,
                "scope": scope, "goal": goal, "assumptions": assumptions or [],
                "budget_limit": budget_limit, "allowed_axioms": axioms,
                **({"discovery_survey_id":discovery_survey_id} if discovery_survey_id is not None else {}),
                **({"direction_id":direction_id} if direction_id is not None else {}),
            }))
            cached = self._check_idempotency(conn, idempotency_key, "register_problem", actor_id, request_hash)
            if cached is not None:
                return cached
            if role == "AI":
                from . import discovery, another
                derived=another.validate_direction_registration(conn,direction_id,title,original_statement,source_ref)
                selected=discovery.validate_registration(conn,actor_id,discovery_survey_id,title,original_statement,source_ref)
                norm = lambda v: " ".join(v.split())
                for existing in conn.execute("SELECT problem_id, title, original_statement, source_ref, version FROM problems"):
                    if norm(existing["original_statement"]) == norm(original_statement) and norm(existing["source_ref"]) == norm(source_ref):
                        response = {"problem_id": existing["problem_id"], "version": existing["version"], "title": existing["title"], "duplicate": True}
                        if derived:
                            if derived["registered_problem_id"] not in (None,existing["problem_id"]): raise ConflictError("Direction already registered")
                            conn.execute("UPDATE research_directions SET registered_problem_id=? WHERE direction_id=?",(existing["problem_id"],direction_id))
                        if selected:
                            conn.execute("UPDATE discovery_surveys SET resolved_problem_id=? WHERE survey_id=?",(existing["problem_id"],discovery_survey_id))
                        self._save_idempotency(conn, idempotency_key, "register_problem", actor_id, response, request_hash)
                        return response
            conn.execute(
                """
                INSERT INTO problems (
                    problem_id, version, title, source_ref, original_statement, scope, goal,
                    assumptions_json, budget_limit, budget_reserved, budget_spent,
                    allowed_axioms_json, progress_status, novelty_status, publication_status,
                    created_at, updated_at
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, 0.0, 0.0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    title,
                    source_ref,
                    original_statement,
                    scope,
                    goal,
                    canonical_json(assumptions or []),
                    float(budget_limit),
                    canonical_json(axioms),
                    ResearchProgress.NOT_STARTED.value,
                    NoveltyStatus.UNINVESTIGATED.value,
                    PublicationStatus.INTERNAL.value,
                    now,
                    now,
                ),
            )
            if role=="AI" and derived:
                if derived["registered_problem_id"] is not None: raise ConflictError("Direction already registered")
                conn.execute("UPDATE research_directions SET registered_problem_id=? WHERE direction_id=?",(pid,direction_id))
                discovery.assign_selected(conn,actor_id,pid,now)
            if role=="AI" and selected:
                conn.execute("INSERT INTO discovery_provenance VALUES (?,?,?,?)",(pid,discovery_survey_id,selected["field"],discovery.source_family(selected["source_url"],selected["title"])))
                conn.execute("UPDATE discovery_surveys SET resolved_problem_id=? WHERE survey_id=?",(pid,discovery_survey_id))
                discovery.assign_selected(conn,actor_id,pid,now)
            self.db.record_event(
                conn,
                problem_id=pid,
                entity_type="problem",
                entity_id=pid,
                event_type="PROBLEM_CREATED",
                payload={"title": title, "budget_limit": budget_limit, "allowed_axioms": axioms},
                actor_id=actor_id,
                session_id=session_id,
            )
            response = {
                "problem_id": pid,
                "version": 1,
                "title": title,
                "budget_limit": float(budget_limit),
                "budget_enforced": False,
                "allowed_axioms": axioms,
            }
            self._save_idempotency(conn, idempotency_key, "register_problem", actor_id, response, request_hash)
            return response

    # ------------------------------------------------------------------
    # State reading & catch-up (Chat-optimized compact view + change feed)
    # ------------------------------------------------------------------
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
            return [{**dict(r), "budget_enforced": False} for r in rows]

    def _state_tx(self, problem_id, *, certification=False):
        from contextlib import contextmanager
        @contextmanager
        def tx():
            with self.db.read_tx() as conn:
                must_write=conn.execute("SELECT 1 FROM work_leases WHERE problem_id=? AND status='ACTIVE' AND expires_at<=?",(problem_id,utc_now())).fetchone()
                if certification:
                    must_write=must_write or conn.execute("SELECT 1 FROM problems WHERE problem_id=? AND (solved_claim_id IS NOT NULL OR publication_status='APPROVED')",(problem_id,)).fetchone()
                if not must_write:
                    yield conn,False
                    return
            with self.db.write_tx() as conn:
                yield conn,True
        return tx()

    def read_state(self, problem_id: str, *, compact: bool = True) -> dict[str, Any]:
        with self._state_tx(problem_id,certification=True) as (conn,write):
            if write: self._reap_expired_leases(conn, problem_id)
            from . import finalization
            if conn.execute("SELECT 1 FROM problems WHERE problem_id=? AND (solved_claim_id IS NOT NULL OR publication_status='APPROVED')",(problem_id,)).fetchone():
                finalization._revoke_if_invalid(self,conn,problem_id)
            prob = conn.execute(
                "SELECT * FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")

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
                        "WHERE problem_id = ? ORDER BY updated_at DESC, rowid ASC", (problem_id,)
                    )
                ]
            else:
                claim_views = [dict(r) for r in conn.execute(
                    "SELECT * FROM claims WHERE problem_id = ? ORDER BY updated_at DESC, rowid ASC",
                    (problem_id,),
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

            return {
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
                    "solved_claim_id": prob["solved_claim_id"],
                    "novelty_status": prob["novelty_status"],
                    "publication_status": prob["publication_status"],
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

    # ------------------------------------------------------------------
    # Branches & Claims (CAS + Conflict Branching + Dependency Invalidation)
    # ------------------------------------------------------------------
    def create_branch(
        self,
        *,
        problem_id: str,
        name: str,
        hypothesis: str,
        actor_id: str,
        session_id: str,
        parent_branch_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            request_hash = sha256_text(canonical_json({k: v for k, v in locals().items() if k not in {"self", "conn", "idempotency_key", "session_id"}}))
            cached = self._check_idempotency(conn, idempotency_key, "create_branch", actor_id, request_hash)
            if cached is not None:
                return cached
            prob = conn.execute(
                "SELECT version FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")
            from .novelty import require_preflight
            require_preflight(conn,problem_id)
            branch_id = f"br_{uuid.uuid4().hex[:10]}"
            now = utc_now()
            conn.execute(
                """
                INSERT INTO branches (branch_id, problem_id, parent_branch_id, base_version, name, hypothesis, status, actor_id, session_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
                """,
                (
                    branch_id,
                    problem_id,
                    parent_branch_id,
                    int(prob["version"]),
                    name,
                    hypothesis,
                    actor_id,
                    session_id,
                    now,
                ),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="branch",
                entity_id=branch_id,
                event_type="BRANCH_CREATED",
                payload={"name": name, "hypothesis": hypothesis, "parent_branch_id": parent_branch_id},
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "branch_id": branch_id,
                "problem_id": problem_id,
                "base_version": int(prob["version"]),
                "name": name,
                "actor_id": actor_id,
            }
            self._save_idempotency(conn, idempotency_key, "create_branch", actor_id, resp, request_hash)
            return resp

    def propose_claim(
        self,
        *,
        problem_id: str,
        title: str,
        statement: str,
        actor_id: str,
        session_id: str,
        formal_statement: str = "",
        assumptions: list[str] | None = None,
        dependencies: list[str] | None = None,
        branch_id: str | None = None,
        parent_claim_id: str | None = None,
        math_result_kind: str = MathResultKind.UNDECIDED.value,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        # Validate enum
        MathResultKind(math_result_kind)
        # Compute the historical fingerprint before introducing local variables.
        request_hash = sha256_text(canonical_json({k: v for k, v in locals().items()
                                                   if k not in {"self", "conn", "idempotency_key", "session_id"}}))
        prepared = []
        def prepare(conn):
            # Replays must not depend on the current dependency graph.
            if self._check_idempotency(conn, idempotency_key, "propose_claim", actor_id, request_hash) is not None:
                return None
            # Preserve the research gate and normal validation order. When
            # parent/branch checks are needed, use the original writer path.
            if branch_id is not None or parent_claim_id is not None:
                return None
            if not conn.execute("SELECT 1 FROM problems WHERE problem_id=?", (problem_id,)).fetchone():
                return None
            from .novelty import require_preflight
            require_preflight(conn, problem_id)
            pinned = self._pin_dependencies(conn, dependencies, problem_id)
            self._dependency_snapshot(conn, None, problem_id, proposed=pinned)
            return pinned

        # Only publish after comparing data_version on the same connection under
        # BEGIN IMMEDIATE. On invalidation, validate normally inside the writer.
        tx = (self.db.prepared_write_tx(prepare, lambda conn, deps: prepared.append(deps), retries=0)
              if dependencies else self.db.write_tx())
        with tx as conn:
            cached = self._check_idempotency(conn, idempotency_key, "propose_claim", actor_id, request_hash)
            if cached is not None:
                return cached
            prob = conn.execute(
                "SELECT problem_id, progress_status FROM problems WHERE problem_id = ?",
                (problem_id,),
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")

            if branch_id is not None and not conn.execute('SELECT 1 FROM branches WHERE branch_id=? AND problem_id=?',(branch_id,problem_id)).fetchone():
                raise NotFoundError('Branch not found in problem')
            if parent_claim_id is not None and not conn.execute('SELECT 1 FROM claims WHERE claim_id=? AND problem_id=?',(parent_claim_id,problem_id)).fetchone():
                raise NotFoundError('Parent claim not found in problem')
            from .novelty import require_preflight
            require_preflight(conn,problem_id)
            claim_id = f"clm_{uuid.uuid4().hex[:10]}"
            assumptions_json = canonical_json(assumptions or [])
            checked = bool(prepared and prepared[0] is not None)
            dependencies = prepared[0] if checked else self._pin_dependencies(conn,dependencies or [],problem_id)
            deps_json = canonical_json(dependencies)
            content_hash = sha256_text(
                canonical_json(
                    {
                        "statement": statement,
                        "formal_statement": formal_statement,
                        "assumptions": assumptions or [],
                        "dependencies": dependencies or [],
                    }
                )
            )
            formal_status = (
                FormalVerificationStatus.FORMALIZING.value
                if formal_statement.strip()
                else FormalVerificationStatus.UNFORMALIZED.value
            )
            now = utc_now()
            conn.execute(
                """
                INSERT INTO claims (
                    claim_id, problem_id, version, parent_claim_id, branch_id, title,
                    statement, formal_statement, assumptions_json, dependencies_json,
                    math_result_kind, formal_status, alignment_status, content_hash,
                    actor_id, session_id, created_at, updated_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    claim_id,
                    problem_id,
                    parent_claim_id,
                    branch_id,
                    title,
                    statement,
                    formal_statement,
                    assumptions_json,
                    deps_json,
                    math_result_kind,
                    formal_status,
                    AlignmentStatus.UNVERIFIED.value,
                    content_hash,
                    actor_id,
                    session_id,
                    now,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO claim_revisions (
                    revision_id, claim_id, version, statement, formal_statement,
                    assumptions_json, dependencies_json, content_hash, actor_id, session_id, created_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"rev_{uuid.uuid4().hex[:10]}",
                    claim_id,
                    statement,
                    formal_statement,
                    assumptions_json,
                    deps_json,
                    content_hash,
                    actor_id,
                    session_id,
                    now,
                ),
            )
            if not checked:
                self._dependency_snapshot(conn,claim_id,problem_id)
            if prob["progress_status"] == ResearchProgress.NOT_STARTED.value:
                conn.execute(
                    "UPDATE problems SET progress_status = ?, updated_at = ? WHERE problem_id = ?",
                    (ResearchProgress.EXPLORING.value, now, problem_id),
                )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="claim",
                entity_id=claim_id,
                event_type="CLAIM_PROPOSED",
                payload={
                    "title": title,
                    "version": 1,
                    "branch_id": branch_id,
                    "math_result_kind": math_result_kind,
                },
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "claim_id": claim_id,
                "version": 1,
                "formal_status": formal_status,
                "alignment_status": AlignmentStatus.UNVERIFIED.value,
                "content_hash": content_hash,
                "actor_id": actor_id,
                "session_id": session_id,
            }
            self._save_idempotency(conn, idempotency_key, "propose_claim", actor_id, resp, request_hash)
            return resp

    def update_claim(
        self,
        *,
        claim_id: str,
        expected_version: int,
        actor_id: str,
        session_id: str,
        statement: str | None = None,
        formal_statement: str | None = None,
        assumptions: list[str] | None = None,
        dependencies: list[str] | None = None,
        math_result_kind: str | None = None,
        branch_on_conflict: bool = False,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Update claim with CAS. Never inherits prior FORMAL_VERIFIED onto new version."""
        if math_result_kind is not None:
            MathResultKind(math_result_kind)

        with self.db.write_tx() as conn:
            request_hash = sha256_text(canonical_json({k: v for k, v in locals().items() if k not in {"self", "conn", "idempotency_key", "session_id"}}))
            cached = self._check_idempotency(conn, idempotency_key, "update_claim", actor_id, request_hash)
            if cached is not None:
                return cached

            row = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ?", (claim_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Claim not found: {claim_id}")

            current_version = int(row["version"])
            new_statement = statement if statement is not None else row["statement"]
            new_formal = formal_statement if formal_statement is not None else row["formal_statement"]
            new_assumptions = (
                assumptions if assumptions is not None else json.loads(row["assumptions_json"])
            )
            new_deps = (
                dependencies if dependencies is not None else json.loads(row["dependencies_json"])
            )
            new_kind = math_result_kind if math_result_kind is not None else row["math_result_kind"]

            if current_version != int(expected_version):
                if not branch_on_conflict:
                    raise ConflictError(
                        f"CAS conflict on claim {claim_id}: expected v{expected_version}, current v{current_version}."
                    )
                base = conn.execute("SELECT * FROM claim_revisions WHERE claim_id=? AND version=?", (claim_id, expected_version)).fetchone()
                if base is None:
                    raise ConflictError("Requested base revision does not exist")
                new_statement = statement if statement is not None else base["statement"]
                new_formal = formal_statement if formal_statement is not None else base["formal_statement"]
                new_assumptions = assumptions if assumptions is not None else json.loads(base["assumptions_json"])
                inherited = json.loads(base["dependencies_json"])
                new_deps = dependencies if dependencies is not None else inherited
                # Preserve conflicting edit as a new branch + derived claim instead of overwriting.
                now = utc_now()
                branch_id = f"br_conflict_{uuid.uuid4().hex[:8]}"
                conn.execute(
                    """
                    INSERT INTO branches (branch_id, problem_id, parent_branch_id, base_version, name, hypothesis, status, actor_id, session_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'CONFLICT_BRANCH', ?, ?, ?)
                    """,
                    (
                        branch_id,
                        row["problem_id"],
                        row["branch_id"],
                        expected_version,
                        f"conflict-from-{claim_id}-v{expected_version}",
                        f"Concurrent update conflict preserved for {actor_id}",
                        actor_id,
                        session_id,
                        now,
                    ),
                )
                forked_claim_id = f"clm_{uuid.uuid4().hex[:10]}"
                new_deps = self._pin_dependencies(conn,new_deps,row["problem_id"],
                    base=(claim_id,base["version"]) if new_deps==inherited else None)
                content_hash = sha256_text(
                    canonical_json(
                        {
                            "statement": new_statement,
                            "formal_statement": new_formal,
                            "assumptions": new_assumptions,
                            "dependencies": new_deps,
                        }
                    )
                )
                formal_status = (
                    FormalVerificationStatus.FORMALIZING.value
                    if new_formal.strip()
                    else FormalVerificationStatus.UNFORMALIZED.value
                )
                conn.execute(
                    """
                    INSERT INTO claims (
                        claim_id, problem_id, version, parent_claim_id, branch_id, title,
                        statement, formal_statement, assumptions_json, dependencies_json,
                        math_result_kind, formal_status, alignment_status, content_hash,
                        actor_id, session_id, created_at, updated_at
                    ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        forked_claim_id,
                        row["problem_id"],
                        claim_id,
                        branch_id,
                        f"{row['title']} (conflict branch)",
                        new_statement,
                        new_formal,
                        canonical_json(new_assumptions),
                        canonical_json(new_deps),
                        new_kind,
                        formal_status,
                        AlignmentStatus.UNVERIFIED.value,
                        content_hash,
                        actor_id,
                        session_id,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """INSERT INTO claim_revisions (revision_id, claim_id, version, statement, formal_statement, assumptions_json, dependencies_json, content_hash, actor_id, session_id, created_at)
                    VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (f"rev_{uuid.uuid4().hex[:10]}", forked_claim_id, new_statement, new_formal, canonical_json(new_assumptions), canonical_json(new_deps), content_hash, actor_id, session_id, now),
                )
                self._dependency_snapshot(conn,forked_claim_id,row["problem_id"])
                self.db.record_event(
                    conn,
                    problem_id=row["problem_id"],
                    entity_type="claim",
                    entity_id=forked_claim_id,
                    event_type="CONFLICT_BRANCHED",
                    payload={
                        "original_claim_id": claim_id,
                        "expected_version": expected_version,
                        "current_version": current_version,
                        "branch_id": branch_id,
                    },
                    actor_id=actor_id,
                    session_id=session_id,
                )
                resp = {
                    "conflict_branched": True,
                    "original_claim_id": claim_id,
                    "claim_id": forked_claim_id,
                    "branch_id": branch_id,
                    "version": 1,
                }
                self._save_idempotency(conn, idempotency_key, "update_claim", actor_id, resp, request_hash)
                return resp

            # Normal CAS update: increment version and invalidate prior formal & alignment status!
            new_deps = self._pin_dependencies(conn,new_deps,row["problem_id"],
                base=(claim_id,current_version) if dependencies is None else None)
            next_version = current_version + 1
            now = utc_now()
            content_hash = sha256_text(
                canonical_json(
                    {
                        "statement": new_statement,
                        "formal_statement": new_formal,
                        "assumptions": new_assumptions,
                        "dependencies": new_deps,
                    }
                )
            )
            # Old FORMAL_VERIFIED MUST NOT carry over to the new version.
            new_formal_status = (
                FormalVerificationStatus.REVERIFY_REQUIRED.value
                if row["formal_status"] == FormalVerificationStatus.FORMAL_VERIFIED.value
                else (
                    FormalVerificationStatus.FORMALIZING.value
                    if new_formal.strip()
                    else FormalVerificationStatus.UNFORMALIZED.value
                )
            )
            new_alignment_status = AlignmentStatus.UNVERIFIED.value
            conn.execute(
                """
                UPDATE claims
                SET version = ?, statement = ?, formal_statement = ?, assumptions_json = ?,
                    dependencies_json = ?, math_result_kind = ?, formal_status = ?,
                    alignment_status = ?, alignment_notes='', alignment_certified_by=NULL, content_hash = ?, actor_id = ?, session_id = ?, updated_at = ?
                WHERE claim_id = ? AND version = ?
                """,
                (
                    next_version,
                    new_statement,
                    new_formal,
                    canonical_json(new_assumptions),
                    canonical_json(new_deps),
                    new_kind,
                    new_formal_status,
                    new_alignment_status,
                    content_hash,
                    actor_id,
                    session_id,
                    now,
                    claim_id,
                    current_version,
                ),
            )
            conn.execute(
                """
                INSERT INTO claim_revisions (
                    revision_id, claim_id, version, statement, formal_statement,
                    assumptions_json, dependencies_json, content_hash, actor_id, session_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"rev_{uuid.uuid4().hex[:10]}",
                    claim_id,
                    next_version,
                    new_statement,
                    new_formal,
                    canonical_json(new_assumptions),
                    canonical_json(new_deps),
                    content_hash,
                    actor_id,
                    session_id,
                    now,
                ),
            )

            self._dependency_snapshot(conn,claim_id,row["problem_id"])
            # Invalidate the entire reverse closure, including old version pins.
            reverse_deps: dict[str, list[str]] = {}
            for dep_cid, deps_json in conn.execute("SELECT claim_id, dependencies_json FROM claims WHERE dependencies_json != '[]'"):
                for dep in json.loads(deps_json):
                    reverse_deps.setdefault(dep.split("@", 1)[0], []).append(dep_cid)
            affected = {claim_id}
            stack = [claim_id]
            while stack:
                cur_cid = stack.pop()
                for dependent in reverse_deps.get(cur_cid, ()):
                    if dependent not in affected:
                        affected.add(dependent)
                        stack.append(dependent)
            invalidated_dependents = sorted(affected - {claim_id})
            for dep_id in invalidated_dependents:
                conn.execute("UPDATE claims SET formal_status='REVERIFY_REQUIRED', alignment_status='UNVERIFIED', updated_at=? WHERE claim_id=?", (now, dep_id))
            for cid in affected:
                conn.execute("DELETE FROM verification_retry_state WHERE job_id IN (SELECT job_id FROM verification_jobs WHERE claim_id=? AND status IN ('QUEUED','RUNNING'))",(cid,))
                conn.execute("UPDATE verification_jobs SET status='STALE',finished_at=? WHERE claim_id=? AND status IN ('QUEUED','RUNNING')",(now,cid))
                conn.execute("UPDATE problems SET solved_claim_id=NULL, solved_claim_version=NULL, progress_status='EXPLORING', publication_status='INTERNAL', publication_approved_by=NULL WHERE solved_claim_id=?", (cid,))

            self.db.record_event(
                conn,
                problem_id=row["problem_id"],
                entity_type="claim",
                entity_id=claim_id,
                event_type="CLAIM_UPDATED",
                payload={
                    "version": next_version,
                    "formal_status": new_formal_status,
                    "invalidated_dependents": invalidated_dependents,
                },
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "conflict_branched": False,
                "claim_id": claim_id,
                "version": next_version,
                "formal_status": new_formal_status,
                "alignment_status": new_alignment_status,
                "invalidated_dependents": invalidated_dependents,
            }
            from . import finalization
            for p in conn.execute("SELECT problem_id FROM problems WHERE solved_claim_id IS NOT NULL OR publication_status='APPROVED'").fetchall():
                finalization._revoke_if_invalid(self,conn,p["problem_id"])
            self._save_idempotency(conn, idempotency_key, "update_claim", actor_id, resp, request_hash)
            return resp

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

    # ------------------------------------------------------------------
    # Leases, Fencing Tokens, Budget Reservation & Result Commit
    # ------------------------------------------------------------------
    def reserve_work(
        self,
        *,
        problem_id: str,
        work_key: str,
        actor_id: str,
        session_id: str,
        ttl_seconds: int = 300,
        budget_amount: float = 1.0,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not math.isfinite(budget_amount) or budget_amount < 0:
            raise ValueError("budget_amount must be finite and non-negative")
        if not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= 86400:
            raise ValueError("ttl_seconds must be between 1 and 86400")
        with self.db.write_tx() as conn:
            request_hash = sha256_text(canonical_json({k: v for k, v in locals().items() if k not in {"self", "conn", "idempotency_key", "session_id"}}))
            cached = self._check_idempotency(conn, idempotency_key, "reserve_work", actor_id, request_hash)
            if cached is not None:
                return cached

            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat()
            self._reap_expired_leases(conn, problem_id, now)

            prob = conn.execute(
                "SELECT budget_limit, budget_reserved, budget_spent FROM problems WHERE problem_id = ?",
                (problem_id,),
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")

            direction = conn.execute("SELECT decision FROM research_rounds WHERE problem_id=? ORDER BY round_no DESC LIMIT 1",(problem_id,)).fetchone()
            from . import team
            focus=team.focus(conn) if team.enabled() else None
            off_focus=bool(focus and focus!=problem_id)
            restricted=bool(direction and (direction["decision"]=="ARCHIVE" or (direction["decision"]=="PENDING" and focus!=problem_id)))
            if off_focus or restricted:
                # Only existence is consulted, and only for these two gates.
                # Do not scan/deduplicate every archive and queue entry inside
                # the global writer while reserving the open, elected topic.
                background=conn.execute("SELECT 1 FROM research_archives WHERE problem_id=? AND status='ARCHIVED_CANDIDATE_NOT_CERTIFIED' UNION ALL SELECT 1 FROM lane_queue WHERE problem_id=? LIMIT 1",(problem_id,problem_id)).fetchone()
                if off_focus and not background:
                    raise ConflictError("New research allocation must follow elected team topic; existing leases and verification may finish.")
                if restricted and not (team.enabled() and background):
                    raise ConflictError("Research allocation is awaiting a vote or archived. Use next_research_problem or reopen_research; existing leases may finish.")
            from .novelty import require_preflight
            require_preflight(conn,problem_id)

            existing = conn.execute(
                "SELECT lease_id, actor_id, expires_at FROM work_leases WHERE problem_id = ? AND work_key = ? AND status = 'ACTIVE'",
                (problem_id, work_key),
            ).fetchone()
            if existing is not None:
                raise LeaseError(
                    f"Work key {work_key!r} is already leased by {existing['actor_id']} until {existing['expires_at']}."
                )

            # The legacy problem limit is retained for historical accounting only.
            if not math.isfinite(float(prob["budget_reserved"]) + float(prob["budget_spent"]) + budget_amount):
                raise ValueError("Work accounting total must remain finite")

            conn.execute(
                "INSERT INTO fencing_counters (work_key, counter) VALUES (?, 1) ON CONFLICT(work_key) DO UPDATE SET counter = counter + 1",
                (work_key,),
            )
            fencing_token = int(
                conn.execute(
                    "SELECT counter FROM fencing_counters WHERE work_key = ?", (work_key,)
                ).fetchone()["counter"]
            )

            lease_id = f"lse_{uuid.uuid4().hex[:10]}"
            expires_at = (now_dt + timedelta(seconds=ttl_seconds)).isoformat()
            conn.execute(
                """
                INSERT INTO work_leases (
                    lease_id, problem_id, work_key, actor_id, session_id,
                    fencing_token, budget_reserved, budget_spent, status, expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 'ACTIVE', ?, ?, ?)
                """,
                (
                    lease_id,
                    problem_id,
                    work_key,
                    actor_id,
                    session_id,
                    fencing_token,
                    float(budget_amount),
                    expires_at,
                    now,
                    now,
                ),
            )
            conn.execute(
                "UPDATE problems SET budget_reserved = budget_reserved + ?, updated_at = ? WHERE problem_id = ?",
                (float(budget_amount), now, problem_id),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="work_lease",
                entity_id=lease_id,
                event_type="WORK_RESERVED",
                payload={"work_key": work_key, "fencing_token": fencing_token, "budget_reserved": budget_amount},
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "lease_id": lease_id,
                "work_key": work_key,
                "fencing_token": fencing_token,
                "budget_reserved": float(budget_amount),
                "expires_at": expires_at,
                "actor_id": actor_id,
            }
            self._save_idempotency(conn, idempotency_key, "reserve_work", actor_id, resp, request_hash)
            return resp

    def commit_result(
        self,
        *,
        problem_id: str,
        kind: str,
        title: str,
        content: str,
        actor_id: str,
        session_id: str,
        claim_id: str | None = None,
        expected_claim_version: int | None = None,
        branch_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        lease_id: str | None = None,
        fencing_token: int | None = None,
        budget_spent: float = 0.0,
        idempotency_key: str | None = None,
        attachments: list[dict] | None = None,
        upload_id: str | None = None,
        trial_ref: dict | None = None,
        composition_check: dict | None = None,
    ) -> dict[str, Any]:
        """Commit an immutable artifact. Rejects expired leases and never sets FORMAL_VERIFIED."""
        if not math.isfinite(budget_spent) or budget_spent < 0:
            raise ValueError("Invalid budget_spent")
        if lease_id is None and (fencing_token is not None or budget_spent):
            raise LeaseError("Budget consumption requires a lease")
        request_hash = sha256_text(canonical_json({k: v for k, v in locals().items() if k not in {"self", "conn", "idempotency_key", "session_id"} and not (k in {"attachments","upload_id","trial_ref","composition_check"} and v is None)}))
        from .auto_lean import canonical_kind
        kind = canonical_kind(kind)
        with composition_preflight(self,locals()) as prepared, self.db.write_tx() as conn:
            cached = self._check_idempotency(conn, idempotency_key, "commit_result", actor_id, request_hash)
            if cached is not None:
                return cached
            from . import attachments as evidence_files
            from . import uploads
            if upload_id is not None:
                if content != "" or not idempotency_key:
                    raise ValueError("Upload commit requires empty content and a stable idempotency key")
                content = uploads.resolve(conn,upload_id=upload_id,actor_id=actor_id,problem_id=problem_id)
            if metadata is not None and not isinstance(metadata,dict):
                raise ValueError("metadata must be an object")
            if evidence_files.KEY in (metadata or {}):
                raise ValueError("Attachment manifest is server-owned")
            files=evidence_files.prepare(attachments if attachments is not None else [])
            stored_metadata=dict(metadata or {})
            if files:
                stored_metadata[evidence_files.KEY]=evidence_files.manifest(files)

            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat()
            if not conn.execute('SELECT 1 FROM problems WHERE problem_id=?',(problem_id,)).fetchone():
                raise NotFoundError(f'Problem not found: {problem_id}')
            self._reap_expired_leases(conn, problem_id, now)

            if lease_id is not None:
                lease = conn.execute(
                    "SELECT * FROM work_leases WHERE lease_id = ? AND problem_id = ?",
                    (lease_id, problem_id),
                ).fetchone()
                if lease is None:
                    raise LeaseError(f"Lease not found: {lease_id}")
                if lease["status"] != "ACTIVE" or _parse_iso(lease["expires_at"]) <= now_dt:
                    raise LeaseError(f"Lease {lease_id} is expired or inactive ({lease['status']}).")
                if lease["actor_id"] != actor_id or lease["session_id"] != session_id:
                    raise LeaseError("Lease belongs to another actor/session.")
                if fencing_token is None or int(lease["fencing_token"]) != int(fencing_token):
                    raise LeaseError(
                        f"Fencing token mismatch for lease {lease_id}: expected {lease['fencing_token']}."
                    )
                reserved = float(lease["budget_reserved"])
                spent = float(budget_spent) if budget_spent > 0 else reserved
                if spent > reserved + 1e-9:
                    raise BudgetExceededError(
                        f"Spent budget ({spent}) exceeds lease reservation ({reserved})."
                    )
                totals = conn.execute("SELECT budget_reserved,budget_spent FROM problems WHERE problem_id=?", (problem_id,)).fetchone()
                if not math.isfinite(float(totals["budget_spent"]) + spent + max(0.0, float(totals["budget_reserved"]) - reserved)):
                    raise ValueError("Work accounting total must remain finite")
                conn.execute(
                    "UPDATE work_leases SET status = 'COMPLETED', budget_spent = ?, updated_at = ? WHERE lease_id = ?",
                    (spent, now, lease_id),
                )
                conn.execute(
                    """
                    UPDATE problems
                    SET budget_reserved = MAX(0.0, budget_reserved - ?),
                        budget_spent = budget_spent + ?,
                        updated_at = ?
                    WHERE problem_id = ?
                    """,
                    (reserved, spent, now, problem_id),
                )

            claim_version: int | None = None
            if claim_id is not None:
                c = conn.execute(
                    "SELECT version FROM claims WHERE claim_id = ? AND problem_id = ?",
                    (claim_id, problem_id),
                ).fetchone()
                if c is None:
                    raise NotFoundError(f"Claim not found: {claim_id}")
                claim_version = int(c["version"])
                if expected_claim_version is None and claim_version != 1:
                    raise ConflictError("An explicit expected_claim_version is required for revised claims.")
                if expected_claim_version is not None and claim_version != expected_claim_version:
                    raise ConflictError("Artifact claim version is stale.")
            elif expected_claim_version is not None:
                raise ValueError("expected_claim_version requires claim_id")
            if branch_id and not conn.execute("SELECT 1 FROM branches WHERE branch_id=? AND problem_id=?", (branch_id, problem_id)).fetchone():
                raise NotFoundError("Branch not found in problem")

            artifact_id = f"art_{uuid.uuid4().hex[:10]}"
            content_hash = sha256_text(content)
            conn.execute(
                """
                INSERT INTO artifacts (
                    artifact_id, problem_id, claim_id, claim_version, branch_id,
                    kind, title, content, content_hash, metadata_json, actor_id, session_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact_id,
                    problem_id,
                    claim_id,
                    claim_version,
                    branch_id,
                    kind,
                    title,
                    content,
                    content_hash,
                    canonical_json(stored_metadata),
                    actor_id,
                    session_id,
                    now,
                ),
            )
            for att_name,att_kind,att_digest,att_data in files:
                conn.execute("INSERT INTO artifact_attachments VALUES (?,?,?,?,?)",(artifact_id,att_name,att_kind,att_digest,att_data))
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="artifact",
                entity_id=artifact_id,
                event_type="RESULT_COMMITTED",
                payload={
                    "kind": kind,
                    "title": title,
                    "claim_id": claim_id,
                    "claim_version": claim_version,
                    "content_hash": content_hash,
                    "lease_id": lease_id,
                },
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "artifact_id": artifact_id,
                "problem_id": problem_id,
                "claim_id": claim_id,
                "claim_version": claim_version,
                "content_hash": content_hash,
                "actor_id": actor_id,
                "session_id": session_id,
            }
            if files:
                resp["attachments"]=evidence_files.manifest(files)
            linked_trial_id = None
            if trial_ref is not None:
                from .v4_trials import link_artifact
                resp["trial_ref"] = link_artifact(conn, actor_id, trial_ref, artifact_id)
                linked_trial_id = resp["trial_ref"]["trial_id"]
            from . import v4_trials
            if v4_trials.active(conn):
                v4_trials.record_usage(
                    conn,
                    source_kind="artifact",
                    source_id=artifact_id,
                    metric="utf8_bytes",
                    segment="body",
                    trial_id=linked_trial_id,
                    quantity=float(len(content.encode("utf-8"))),
                    unit="bytes",
                    quality="PROXY",
                    coverage={"kind": kind},
                )
            if composition_check is not None:
                if not v4_trials.advisory_readable(conn):
                    raise ConflictError("v4 composition check unavailable")
                resp["composition_check"]=prepared.finalize(conn,claim_version=claim_version,content_hash=content_hash,check=composition_check)
            self._save_idempotency(conn, idempotency_key, "commit_result", actor_id, resp, request_hash)
            if upload_id is not None:
                uploads.consume(conn,upload_id,artifact_id)
            return resp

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

    @staticmethod
    def _legacy_version(conn, base, child, problem_id, history):
        """Recover bare edges from ordered creation/update events, never wall time."""
        def timeline(cid):
            if cid not in history:
                rows=conn.execute("""SELECT event_id,event_type,payload_json FROM events
                    WHERE problem_id=? AND entity_type='claim' AND entity_id=?
                    AND event_type IN ('CLAIM_PROPOSED','CONFLICT_BRANCHED','CLAIM_UPDATED')
                    ORDER BY event_id""",(problem_id,cid)).fetchall()
                versions=conn.execute("SELECT version FROM claim_revisions WHERE claim_id=? ORDER BY version",(cid,)).fetchall()
                if not rows or len(rows)!=len(versions):
                    raise ConflictError("Incomplete dependency history; explicit revision required")
                for i,(event,revision) in enumerate(zip(rows,versions),1):
                    payload=json.loads(event["payload_json"])
                    v=1 if event["event_type"]=="CONFLICT_BRANCHED" else payload.get("version") if isinstance(payload,dict) else None
                    if (i==1)==(event["event_type"]=="CLAIM_UPDATED") or type(v)!=int or v!=i or revision[0]!=i:
                        raise ConflictError("Ambiguous dependency history; explicit revision required")
                history[cid]=[r[0] for r in rows]
            return history[cid]
        from bisect import bisect_left
        cid,version=base
        order=timeline(cid)
        if not 1<=version<=len(order): raise ConflictError("Unknown dependency base")
        choice=bisect_left(timeline(child),order[version-1])
        if not choice: raise ConflictError("No dependency revision at base event")
        return choice

    def _pin_dependencies(self,conn,refs,problem_id,*,base=None):
        if not isinstance(refs,list): raise ValueError("Dependencies must be a list")
        out=[]
        history={}
        for ref in refs:
            if not isinstance(ref,str) or not ref or ref.count("@")>1: raise ValueError("Invalid dependency reference")
            cid,sep,version=ref.partition("@")
            row=conn.execute("SELECT version,problem_id FROM claims WHERE claim_id=?",(cid,)).fetchone()
            if row is None: raise NotFoundError("Dependency missing")
            if not sep and row["problem_id"]!=problem_id: raise ConflictError("Cross-problem dependency requires claim_id@version")
            if sep and (not version.isascii() or not version.isdecimal() or int(version)<1): raise ValueError("Invalid pinned dependency version")
            selected=int(version) if sep else (self._legacy_version(conn,base,cid,problem_id,history) if base else row["version"])
            out.append(cid+"@"+str(selected))
        return out

    def _dependency_snapshot(self, conn, claim_id: str | None, problem_id: str, *, budget=None, proposed=None, revision_cache=None, stats=None) -> dict[str, Any]:
        snapshot = {}
        visiting = set()
        heights = {}
        longest_child = {}
        history={}
        from .research_cycle import _row
        # Bound path length independently of traversal order or memo hits.
        max_depth=min(MAX_DEPENDENCY_DEPTH,getattr(budget,"max_depth",MAX_DEPENDENCY_DEPTH))
        from .trust_provenance import MAX_DEPENDENCY_EDGES, MAX_DEPENDENCY_NODES
        if proposed is None and not isinstance(claim_id,str):
            raise ValueError("Expected claim ID")
        edges = 0
        def load(ref, parent_problem, base):
            if budget is not None:
                budget.add_candidate()
            cid, sep, version = ref.partition("@")
            if cid in visiting:
                raise ConflictError("Cyclic claim dependency")
            if sep and cid in snapshot and version.isdecimal() and int(version) == snapshot[cid]["version"]:
                return cid, None, None
            # Passed only by a single read snapshot of the Next queue. Never
            # reuse a legacy unversioned edge, a verdict, a height or a budget.
            cached = revision_cache.get(ref) if sep and revision_cache is not None else None
            if cached is not None:
                row, rev = cached
            else:
                row = _row(conn, "SELECT version,content_hash,dependencies_json,problem_id FROM claims WHERE claim_id=?", (cid,))
                if row is None:
                    raise NotFoundError("Dependency missing")
                if not sep and row["problem_id"] != parent_problem:
                    raise ConflictError("Cross-problem dependency requires claim_id@version")
                if sep:
                    if not version.isdecimal() or int(version) < 1:
                        raise ValueError("Invalid pinned dependency version")
                    rev = _row(conn, "SELECT version,content_hash,dependencies_json FROM claim_revisions WHERE claim_id=? AND version=?", (cid, int(version)))
                    if rev is None:
                        raise NotFoundError("Pinned dependency revision missing")
                elif base is not None:
                    selected=self._legacy_version(conn,base,cid,parent_problem,history)
                    rev=_row(conn, "SELECT version,content_hash,dependencies_json FROM claim_revisions WHERE claim_id=? AND version=?",(cid,selected))
                    if rev is None: raise ConflictError("Missing historical dependency")
                else:
                    rev = row
                if sep and revision_cache is not None and len(revision_cache) < 2048:
                    revision_cache[ref] = (row, rev)
            item = {"version": rev["version"], "hash": rev["content_hash"]}
            if cid in snapshot:
                if snapshot[cid] != item:
                    raise ConflictError("Conflicting dependency revisions")
                return cid, None, None
            return cid, row, rev

        # Explicit DFS. An exit frame validates the longest path even if a
        # shared descendant was first reached by a shorter path.
        if proposed is not None:
            if claim_id is not None or any("@" not in r for r in proposed):
                raise ValueError("Expected a new claim with pinned dependencies")
            roots = proposed
            visiting.add(None)
        else:
            roots = [claim_id]
        if len(roots) > MAX_DEPENDENCY_EDGES:
            raise ConflictError("Dependency edge budget exceeded")
        stack = [(iter(roots), problem_id, None, None, 0)]
        while stack:
            it, parent, base, item, height = stack[-1]
            ref = next(it, None)
            if ref is None:
                stack.pop()
                if base is not None:
                    cid = base[0]
                    visiting.remove(cid)
                    heights[cid] = height
                    if cid != claim_id:
                        snapshot[cid] = item
                if not stack:
                    break
                child_height = height
            else:
                edges += 1
                if edges > MAX_DEPENDENCY_EDGES + int(proposed is None):
                    raise ConflictError("Dependency edge budget exceeded")
                cid, row, rev = load(ref, parent, base)
                if len(visiting) > max_depth:
                    raise ConflictError(f"Dependency depth limit {max_depth} exceeded at {cid}")
                if row is not None:
                    if len(heights) + len(visiting) >= MAX_DEPENDENCY_NODES:
                        raise ConflictError("Dependency node budget exceeded")
                    children = json.loads(rev["dependencies_json"])
                    if not isinstance(children,list) or any(not isinstance(z,str) or not z for z in children):
                        raise ConflictError("Invalid stored dependency")
                    visiting.add(cid)
                    stack.append((iter(children),row["problem_id"],(cid,rev["version"]),
                                  {"version":rev["version"],"hash":rev["content_hash"]},0))
                    continue
                child_height = heights[cid]
            # The outer iterator for a real root is not itself a claim.
            if len(stack)==1 and proposed is None:
                continue
            frame=stack[-1]
            longest=max(frame[4],child_height+1)
            if longest>max_depth:
                raise ConflictError(f"Dependency depth limit {max_depth} exceeded via {cid}")
            if stats is not None and longest > frame[4]:
                longest_child[frame[2][0] if frame[2] is not None else None] = cid
            stack[-1]=(*frame[:4],longest)
        if stats is not None:
            path=[]
            current=claim_id
            while current in longest_child:
                current=longest_child[current]
                path.append(f"{current}@{snapshot[current]['version']}")
            stats.update(depth=len(path),longest_path=path,edges=edges-int(proposed is None),
                         max_nodes=MAX_DEPENDENCY_NODES,max_edges=MAX_DEPENDENCY_EDGES)
        return snapshot

    def list_artifacts(self, problem_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.db.read_tx() as conn:
            return [dict(r) for r in conn.execute("SELECT artifact_id, problem_id, claim_id, claim_version, branch_id, kind, title, content_hash, actor_id, created_at FROM artifacts WHERE problem_id=? ORDER BY created_at, artifact_id LIMIT ? OFFSET ?", (problem_id, max(1,min(limit,200)),max(0,offset)))]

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

    # ------------------------------------------------------------------
    # Verification Request & Read (AI cannot write FORMAL_VERIFIED!)
    # ------------------------------------------------------------------
    def request_verification(
        self,
        *,
        problem_id: str,
        claim_id: str,
        artifact_id: str,
        target_declaration: str,
        actor_id: str,
        session_id: str,
        idempotency_key: str | None = None,
        after_attempt_id: str | None = None,
        resource_mode: str | None = None,
        requested_memory_mb: int | None = None,
        resource_reason: str | None = None,
    ) -> dict[str, Any]:
        return self._queue_verification(**{k: v for k, v in locals().items() if k != "self"})

    def _queue_verification(
        self,
        *,
        automatic: bool = False,
        problem_id: str,
        claim_id: str,
        artifact_id: str,
        target_declaration: str,
        actor_id: str,
        session_id: str,
        idempotency_key: str | None = None,
        after_attempt_id: str | None = None,
        resource_mode: str | None = None,
        requested_memory_mb: int | None = None,
        resource_reason: str | None = None,
    ) -> dict[str, Any]:
        request_hash = sha256_text(canonical_json({
            "problem_id":problem_id, "claim_id":claim_id, "artifact_id":artifact_id,
            "target_declaration":target_declaration, "actor_id":actor_id,
            **{k:v for k,v in (("after_attempt_id",after_attempt_id), ("resource_mode",resource_mode),
                               ("requested_memory_mb",requested_memory_mb), ("resource_reason",resource_reason))
               if v is not None}}))
        from . import exclusive_resources, v4_order, v4_trials
        def prepare(conn):
            resource=exclusive_resources.parse(resource_mode,requested_memory_mb,resource_reason)
            cached = self._check_idempotency(conn, idempotency_key, "request_verification", actor_id, request_hash)
            if cached is not None:
                return cached, None, None

            prob = conn.execute(
                "SELECT allowed_axioms_json FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")

            claim = conn.execute(
                "SELECT version,formal_statement,content_hash FROM claims WHERE claim_id = ? AND problem_id = ?",
                (claim_id, problem_id),
            ).fetchone()
            if claim is None:
                raise NotFoundError(f"Claim not found: {claim_id}")

            art = conn.execute(
                "SELECT kind,claim_id,claim_version,content_hash FROM artifacts WHERE artifact_id = ? AND problem_id = ?",
                (artifact_id, problem_id),
            ).fetchone()
            if art is None:
                raise NotFoundError(f"Artifact not found: {artifact_id}")

            kind = art["kind"]
            if automatic:
                from .auto_lean import validate_ready, canonical_kind
                validate_ready(conn, artifact_id, target_declaration, after_attempt_id, actor_id)
                kind = canonical_kind(kind)
            if art["claim_id"] != claim_id or art["claim_version"] != claim["version"] or kind != "lean_proof":
                raise ConflictError("Verification requires a Lean artifact belonging to the exact current claim version.")
            if not claim["formal_statement"].strip():
                raise CertificationError("Claim requires a formal statement before verification.")
            dep_snapshot = self._dependency_snapshot(conn, claim_id, problem_id)
            # Historical pins are valid research references, not current formal certification.
            for dep_id, expected in dep_snapshot.items():
                dep = conn.execute("SELECT version,content_hash FROM claims WHERE claim_id=?", (dep_id,)).fetchone()
                if dep["version"] != expected["version"] or dep["content_hash"] != expected["hash"]:
                    raise CertificationError("Historical dependency pin requires current re-verification before formal certification.")
            # Repeated transport requests must not enqueue duplicate live
            # computations. A later formalization still needs a fresh job.
            dep_snapshot_json = canonical_json(dep_snapshot)
            binding=None
            if v4_trials.active(conn):
                fixed={"problem_id":problem_id,"claim_id":claim_id,"claim_version":claim["version"],
                       "artifact_id":artifact_id,"artifact_hash":art["content_hash"],"target_declaration":target_declaration,
                       "claim_hash":claim["content_hash"],"formal_statement":claim["formal_statement"],
                       "dependencies_snapshot_json":dep_snapshot_json,"allowed_axioms_json":prob["allowed_axioms_json"]}
                binding=v4_order.choose(self,conn,fixed,after_attempt_id)
                if automatic and binding.get("purpose") != ("FORMAL" if after_attempt_id else "EXPLORATION"):
                    raise ConflictError("Unexpected automatic verification binding")
                if binding.get("purpose")=="FORMAL":
                    from . import finalization
                    state=finalization._evaluate(self,conn,binding["attempt_id"])
                    if state["status"]=="WAITING_SOURCE_DEPENDENCY_CERTIFICATION":
                        raise ConflictError("Current signed proof retained. Resolve source dependencies before retrying.")
                rows=conn.execute("""SELECT j.* FROM verification_jobs j WHERE j.claim_id=? AND j.claim_version=?
                    AND j.artifact_id=? AND j.artifact_hash=? AND j.target_declaration=? AND j.claim_hash=?
                    AND j.formal_statement=? AND j.dependencies_snapshot_json=? AND j.allowed_axioms_json=?
                    AND j.status IN ('QUEUED','RUNNING') ORDER BY j.created_at DESC,j.job_id DESC""",
                    (claim_id,claim["version"],artifact_id,art["content_hash"],target_declaration,claim["content_hash"],
                     claim["formal_statement"],dep_snapshot_json,prob["allowed_axioms_json"]))
                existing=next((j for j in rows if v4_order.same_binding(conn,j,binding)),None)
            else:
                if after_attempt_id is not None:raise ConflictError("v4 migration required")
                existing=conn.execute("""SELECT j.* FROM verification_jobs j WHERE j.claim_id=? AND j.claim_version=?
                    AND j.artifact_id=? AND j.artifact_hash=? AND j.target_declaration=? AND j.claim_hash=?
                    AND j.formal_statement=? AND j.dependencies_snapshot_json=? AND j.allowed_axioms_json=?
                    AND j.status IN ('QUEUED','RUNNING') AND NOT EXISTS (
                        SELECT 1 FROM formalization_attempts f WHERE f.formal_claim_id=j.claim_id
                        AND f.formal_artifact_id=j.artifact_id AND f.created_at>j.created_at)
                    ORDER BY j.created_at DESC,j.job_id DESC LIMIT 1""",
                    (claim_id,claim["version"],artifact_id,art["content_hash"],target_declaration,claim["content_hash"],
                     claim["formal_statement"],dep_snapshot_json,prob["allowed_axioms_json"])).fetchone()
            if existing:
                exclusive_resources.match(conn,"job",existing["job_id"],actor_id,resource)
                existing_resp={k:existing[k] for k in ("job_id","status","claim_id","claim_version","artifact_id","artifact_hash")}
                if resource is not None:existing_resp["resource_request"]=resource
                existing_resp["deduplicated"]=True
                if binding is not None:existing_resp["formal_binding"]=binding
                return None, existing_resp, None
            return None, None, (resource, prob, claim, art, dep_snapshot, binding)

        # Consume only a snapshot fenced on the same connection by
        # PRAGMA data_version after BEGIN IMMEDIATE. The write is never retried.
        plans = []
        with self.db.prepared_write_tx(prepare, lambda _, value: plans.append(value),
                                       retries=2, require_prepared=True,
                                       conflict="VERIFICATION_SNAPSHOT_CHANGED", retry_spread_ms=80) as conn:
            cached, existing_resp, new_plan = plans[0]
            if cached is not None:
                return cached
            if existing_resp is not None:
                self._save_idempotency(conn,idempotency_key,"request_verification",actor_id,existing_resp,request_hash)
                return existing_resp
            resource, prob, claim, art, dep_snapshot, binding = new_plan
            job_id = f"vjob_{uuid.uuid4().hex[:10]}"
            now = utc_now()
            conn.execute(
                """
                INSERT INTO verification_jobs (
                    job_id, problem_id, claim_id, claim_version, artifact_id, artifact_hash,
                    target_declaration, allowed_axioms_json, status, requested_by, session_id, created_at,
                    claim_hash, formal_statement, dependencies_snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    problem_id,
                    claim_id,
                    int(claim["version"]),
                    artifact_id,
                    art["content_hash"],
                    target_declaration,
                    prob["allowed_axioms_json"],
                    actor_id,
                    session_id,
                    now,
                    claim["content_hash"],
                    claim["formal_statement"],
                    canonical_json(dep_snapshot),
                ),
            )
            exclusive_resources.attach(conn,"job",job_id,actor_id,resource)
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="verification_job",
                entity_id=job_id,
                event_type="VERIFICATION_REQUESTED",
                payload={
                    "claim_id": claim_id,
                    "claim_version": int(claim["version"]),
                    "artifact_id": artifact_id,
                    "target_declaration": target_declaration,
                    **({"automatic":True} if automatic else {}),
                    **({"v4_binding":binding} if binding is not None else {}),
                    **({"resource_request":resource} if resource is not None else {}),
                },
                actor_id=actor_id,
                session_id=session_id,
            )
            resp = {
                "job_id": job_id,
                "status": "QUEUED",
                "claim_id": claim_id,
                "claim_version": int(claim["version"]),
                "artifact_id": artifact_id,
                "artifact_hash": art["content_hash"],
            }
            if resource is not None:resp["resource_request"]=resource
            if binding is not None:
                resp["formal_binding"] = binding
                if binding.get("purpose") == "EXPLORATION" and after_attempt_id is None:
                    resp["formal_binding_notice"] = "Standalone exploration verification (not bound to a formalization attempt). Pass after_attempt_id to bind a specific formal submission."
                owner_tid = v4_trials.owner_trial_id(conn, "attempt", binding["attempt_id"]) if binding.get("attempt_id") else v4_trials.owner_trial_id(conn, "artifact", artifact_id)
                v4_trials.record_usage(
                    conn,
                    source_kind="job",
                    source_id=job_id,
                    metric="verification_request",
                    segment="initial",
                    trial_id=owner_tid,
                    quantity=1.0,
                    unit="job",
                    quality="OBSERVED",
                    coverage={"purpose": binding.get("purpose")},
                )
            self._save_idempotency(conn, idempotency_key, "request_verification", actor_id, resp, request_hash)
            return resp

    def read_verification(
        self, *, job_id: str | None = None, claim_id: str | None = None, limit: int = 20, offset: int = 0
    ) -> dict[str, Any]:
        if type(limit) is not int or not 1<=limit<=50 or type(offset) is not int or offset<0:
            raise ValueError("limit must be 1..50 and offset a nonnegative integer")
        if bool(job_id)==bool(claim_id): raise ValueError("Provide exactly one of job_id or claim_id.")
        with self.db.read_tx() as conn:
            if job_id:
                job = conn.execute(
                    "SELECT * FROM verification_jobs WHERE job_id = ?", (job_id,)
                ).fetchone()
                if job is None:
                    raise NotFoundError(f"Verification job not found: {job_id}")
                ev_rows = conn.execute(
                    "SELECT * FROM verification_evidence WHERE job_id = ? ORDER BY created_at DESC,evidence_id DESC LIMIT ? OFFSET ?",
                    (job_id,limit,offset),
                ).fetchall()
                ev_list = [self._format_evidence(dict(r), conn) for r in ev_rows]
                total=conn.execute("SELECT count(*) FROM verification_evidence WHERE job_id=?",(job_id,)).fetchone()[0]
                retry=conn.execute("SELECT * FROM verification_retry_state WHERE job_id=?",(job_id,)).fetchone()
                retry_state=None
                if retry:
                    history=json.loads(retry["diagnostics_json"])
                    last=history[-1] if history else {}
                    retry_state={"ready_at":retry["ready_at"],"time_budget_index":retry["next_attempt"],
                        "next_memory_mb":last.get("next_memory_mb",4096),"last_resource_kind":last.get("resource_kind"),
                        "admission_waits":sum(x.get("admission_waits",0) for x in history),"last_stage_count":len(last.get("stages",[]))}
                    if last.get("resource_kind")=="ADMISSION_WAIT" and last.get("stages"):
                        retry_state["last_admission"]={k:v for k,v in last["stages"][-1].items() if k in ("stage","memory_mb","host_available_mb","guest_available_mb","busy")}
                from . import exclusive_resources
                resource=exclusive_resources.read(conn,"job",job_id)
                return {"job": dict(job), "evidence": ev_list,"retry_state":retry_state,"evidence_count":total,
                    **({"resource_request":resource} if resource is not None else {}),
                    "next_offset":offset+len(ev_list) if offset+len(ev_list)<total else None}
            if claim_id:
                ev_rows = conn.execute(
                    "SELECT * FROM verification_evidence WHERE claim_id = ? ORDER BY created_at DESC,evidence_id DESC LIMIT ? OFFSET ?",
                    (claim_id,limit,offset),
                ).fetchall()
                total=conn.execute("SELECT count(*) FROM verification_evidence WHERE claim_id=?",(claim_id,)).fetchone()[0]
                return {
                    "claim_id": claim_id,
                    "evidence": [self._format_evidence(dict(r), conn) for r in ev_rows],
                    "evidence_count":total,"next_offset":offset+len(ev_rows) if offset+len(ev_rows)<total else None,
                }
            raise ValueError("Provide either job_id or claim_id.")

    def _format_evidence(self, row: dict[str, Any], conn, *, budget=None) -> dict[str, Any]:
        from .verifier import verify_ed25519, public_key_path
        from .trusted_profile import current_profile
        if budget is not None:budget.add_signature()
        sig_valid = (row.get("policy_version") in (3,4) and verify_ed25519(public_key_path(self.db), row)) or (row.get("policy_version") == 2 and verify_evidence_signature(self.verifier_secret, row))
        effective = row["verdict"] if sig_valid else "INVALID_SIGNATURE"
        if sig_valid:
            claim = conn.execute("SELECT version, content_hash, problem_id FROM claims WHERE claim_id=?", (row["claim_id"],)).fetchone()
            if budget is not None:
                size=conn.execute("SELECT length(CAST(content AS BLOB)) FROM artifacts WHERE artifact_id=?",(row["artifact_id"],)).fetchone()
                if size:budget.add_bytes(size[0])
            artifact = conn.execute("SELECT content FROM artifacts WHERE artifact_id=?", (row["artifact_id"],)).fetchone()
            try:
                if claim is None or claim["version"] != row["claim_version"] or claim["content_hash"] != row["claim_hash"] or artifact is None or sha256_text(artifact["content"]) != row["artifact_hash"] or self._dependency_snapshot(conn, row["claim_id"], claim["problem_id"],budget=budget) != json.loads(row["dependencies_snapshot_json"]):
                    effective = "STALE"
                for dep_id, expected in json.loads(row["dependencies_snapshot_json"]).items():
                    dep = conn.execute("SELECT version,content_hash FROM claims WHERE claim_id=?", (dep_id,)).fetchone()
                    if dep is None or dep["version"] != expected["version"] or dep["content_hash"] != expected["hash"]:
                        effective = "STALE"
            except (ConflictError, NotFoundError):
                effective = "STALE"
        if effective=="FORMAL_VERIFIED" and row.get("policy_version")==3: effective="REVERIFY_REQUIRED"
        return {
            **row,
            "axioms_used": json.loads(row["axioms_used_json"]),
            "unauthorized_axioms": json.loads(row["unauthorized_axioms_json"]),
            "signature_valid": sig_valid,
            "effective_verdict": effective,
            "final_certification_eligible": effective=="FORMAL_VERIFIED" and row.get("policy_version")==4 and current_profile(row["toolchain_version"]),
        }

    # ------------------------------------------------------------------
    # Independent Reviews & Literature
    # ------------------------------------------------------------------
    def record_review(
        self,
        *,
        claim_id: str,
        kind: str,
        reviewer_actor_id: str,
        session_id: str,
        method: str,
        verdict: str,
        notes: str,
        disclosed_at: str | None = None,
        expected_claim_version: int | None = None,
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            claim = conn.execute(
                "SELECT c.problem_id, c.version, c.actor_id AS original_author_actor_id, COALESCE(r.actor_id, c.actor_id) AS author_actor_id FROM claims c LEFT JOIN claim_revisions r ON r.claim_id=c.claim_id AND r.version=c.version WHERE c.claim_id = ?", (claim_id,)
            ).fetchone()
            if claim is None:
                raise NotFoundError(f"Claim not found: {claim_id}")
            if expected_claim_version is not None and claim["version"] != expected_claim_version:
                raise ConflictError("Review target version is stale.")
            from .trust_provenance import authors
            if reviewer_actor_id in authors(conn,claim_id,claim["version"]):
                raise PermissionBoundaryError("Self review is not permitted")
            if any(not isinstance(v,str) or not v.strip() or len(v)>16000 for v in (kind,method,verdict,notes)):
                raise ValueError("Review fields require nonempty text up to 16000 characters")
            relationship = review_relationship(claim["author_actor_id"], reviewer_actor_id)
            provenance = {"author_actor_id": claim["author_actor_id"],
                          "author_family": family_of(claim["author_actor_id"]),
                          "reviewer_family": family_of(reviewer_actor_id),
                          "review_relationship": relationship}
            review_id = f"revw_{uuid.uuid4().hex[:10]}"
            now = utc_now()
            conn.execute(
                """
                INSERT INTO reviews (
                    review_id, claim_id, claim_version, kind, reviewer_actor_id,
                    session_id, disclosed_at, method, verdict, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    claim_id,
                    int(claim["version"]),
                    kind,
                    reviewer_actor_id,
                    session_id,
                    disclosed_at or now,
                    method,
                    verdict,
                    notes,
                    now,
                ),
            )
            self.db.record_event(
                conn,
                problem_id=claim["problem_id"],
                entity_type="review",
                entity_id=review_id,
                event_type="REVIEW_RECORDED",
                payload={"claim_id": claim_id, "kind": kind, "verdict": verdict, "method": method, **provenance},
                actor_id=reviewer_actor_id,
                session_id=session_id,
            )
            return {"review_id": review_id, "claim_id": claim_id, "claim_version": int(claim["version"]), **provenance}

    def add_literature(
        self,
        *,
        problem_id: str,
        citation: str,
        url: str,
        reference_section: str,
        relation_to_problem: str,
        checked_scope: str,
        actor_id: str,
        session_id: str,
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            if not conn.execute('SELECT 1 FROM problems WHERE problem_id=?',(problem_id,)).fetchone():
                raise NotFoundError(f'Problem not found: {problem_id}')
            lit_id = f"lit_{uuid.uuid4().hex[:10]}"
            now = utc_now()
            conn.execute(
                """
                INSERT INTO literature (
                    lit_id, problem_id, citation, url, retrieved_at, reference_section,
                    relation_to_problem, checked_scope, actor_id, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lit_id,
                    problem_id,
                    citation,
                    url,
                    now,
                    reference_section,
                    relation_to_problem,
                    checked_scope,
                    actor_id,
                    session_id,
                ),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="literature",
                entity_id=lit_id,
                event_type="LITERATURE_ADDED",
                payload={"citation": citation, "url": url},
                actor_id=actor_id,
                session_id=session_id,
            )
            return {"lit_id": lit_id, "problem_id": problem_id, "retrieved_at": now}

    # ------------------------------------------------------------------
    # Governance: Alignment, Novelty, Solution Certification, Publication
    # ------------------------------------------------------------------
    def certify_alignment(
        self,
        *,
        claim_id: str,
        expected_claim_version: int,
        alignment_status: str,
        notes: str,
        human_actor_id: str,
    ) -> dict[str, Any]:
        AlignmentStatus(alignment_status)
        with self.db.write_tx() as conn:
            self._require_human(conn, human_actor_id)
            claim = conn.execute(
                "SELECT problem_id, version FROM claims WHERE claim_id = ?", (claim_id,)
            ).fetchone()
            if claim is None:
                raise NotFoundError(f"Claim not found: {claim_id}")
            if int(claim["version"]) != int(expected_claim_version):
                raise ConflictError(
                    f"Alignment target version mismatch: expected v{expected_claim_version}, current v{claim['version']}."
                )
            now = utc_now()
            conn.execute(
                """
                UPDATE claims
                SET alignment_status = ?, alignment_notes = ?, alignment_certified_by = ?, updated_at = ?
                WHERE claim_id = ?
                """,
                (alignment_status, notes, human_actor_id, now, claim_id),
            )
            if alignment_status != AlignmentStatus.SUFFICIENT.value:
                conn.execute("UPDATE problems SET solved_claim_id=NULL, solved_claim_version=NULL, progress_status='EXPLORING', publication_status='INTERNAL', publication_approved_by=NULL WHERE solved_claim_id=?", (claim_id,))
            self.db.record_event(
                conn,
                problem_id=claim["problem_id"],
                entity_type="claim",
                entity_id=claim_id,
                event_type="ALIGNMENT_CERTIFIED",
                payload={"claim_version": expected_claim_version, "alignment_status": alignment_status},
                actor_id=human_actor_id,
                session_id="human-cli",
            )
            from . import finalization
            finalization._revoke_all_invalid(self,conn,claim["problem_id"])
            return {
                "claim_id": claim_id,
                "claim_version": expected_claim_version,
                "alignment_status": alignment_status,
            }

    def update_novelty(
        self,
        *,
        problem_id: str,
        novelty_status: str,
        evidence: str,
        human_actor_id: str,
    ) -> dict[str, Any]:
        NoveltyStatus(novelty_status)
        with self.db.write_tx() as conn:
            self._require_human(conn, human_actor_id)
            prob = conn.execute(
                "SELECT problem_id FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")
            now = utc_now()
            conn.execute(
                "UPDATE problems SET novelty_status = ?, novelty_evidence = ?, updated_at = ? WHERE problem_id = ?",
                (novelty_status, evidence, now, problem_id),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="problem",
                entity_id=problem_id,
                event_type="NOVELTY_UPDATED",
                payload={"novelty_status": novelty_status},
                actor_id=human_actor_id,
                session_id="human-cli",
            )
            from . import finalization
            finalization._revoke_if_invalid(self,conn,problem_id)
            return {"problem_id": problem_id, "novelty_status": novelty_status}

    def mark_problem_solved(
        self,
        *,
        problem_id: str,
        claim_id: str,
        human_actor_id: str,
    ) -> dict[str, Any]:
        """Certify original problem resolution ONLY if all orthogonal gates pass."""
        with self.db.write_tx() as conn:
            self._require_human(conn, human_actor_id)
            claim = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ? AND problem_id = ?",
                (claim_id, problem_id),
            ).fetchone()
            if claim is None:
                raise NotFoundError(f"Claim {claim_id} not found for problem {problem_id}.")

            from . import finalization
            final_gate = finalization.require_certification(self, conn, problem_id, claim_id)

            # Gate 1: Math result kind cannot be merely computational or conditional
            if claim["math_result_kind"] not in (
                MathResultKind.PROOF_CANDIDATE.value,
                MathResultKind.COUNTEREXAMPLE_CANDIDATE.value,
            ):
                raise CertificationError(
                    f"Claim kind {claim['math_result_kind']!r} cannot certify full problem resolution."
                )

            # Gate 2: Original problem alignment must be SUFFICIENT
            if claim["alignment_status"] != AlignmentStatus.SUFFICIENT.value:
                raise CertificationError(
                    f"Alignment status is {claim['alignment_status']!r}; SUFFICIENT is required."
                )

            # Gate 3: Signed FORMAL_VERIFIED evidence for exact current claim version
            if claim["formal_status"] != FormalVerificationStatus.FORMAL_VERIFIED.value:
                raise CertificationError(
                    f"Claim formal_status is {claim['formal_status']!r}; FORMAL_VERIFIED is required."
                )

            ev_rows = conn.execute(
                """
                SELECT * FROM verification_evidence
                WHERE claim_id = ? AND claim_version = ?
                ORDER BY created_at DESC
                """,
                (claim_id, int(claim["version"])),
            ).fetchall()
            valid_ev = None
            for r in ev_rows:
                rd = dict(r)
                if (
                    rd["evidence_id"] == final_gate["evidence_id"]
                    and rd["verdict"] == FormalVerificationStatus.FORMAL_VERIFIED.value
                    and rd["policy_version"] == 4
                    and rd["claim_hash"] == claim["content_hash"]
                    and json.loads(rd["dependencies_snapshot_json"]) == self._dependency_snapshot(conn, claim_id, problem_id)
                    and self._format_evidence(rd, conn)["effective_verdict"] == "FORMAL_VERIFIED"
                    and not json.loads(rd["unauthorized_axioms_json"])
                ):
                    art = conn.execute(
                        "SELECT content FROM artifacts WHERE artifact_id = ?",
                        (rd["artifact_id"],),
                    ).fetchone()
                    if art and sha256_text(art["content"]) == rd["artifact_hash"]:
                        valid_ev = rd
                        break
            if valid_ev is None:
                raise CertificationError(
                    "No valid trusted-verifier signed FORMAL_VERIFIED evidence matches the current claim version."
                )

            # require_certification already resolved the exact semantic source
            # and formal verifier dependency gates. Keep the formal check tied
            # to the selected signed evidence, never an archive substitute.
            if not any(e["evidence_id"]==valid_ev["evidence_id"] for e in finalization._trusted(self,conn,claim_id,valid_ev["artifact_id"])):
                raise CertificationError("Exact formal dependency trust is no longer valid.")

            now = utc_now()
            conn.execute(
                """
                UPDATE problems
                SET solved_claim_id = ?, solved_claim_version = ?, progress_status = ?, updated_at = ?
                WHERE problem_id = ?
                """,
                (
                    claim_id,
                    int(claim["version"]),
                    ResearchProgress.CANDIDATE.value,
                    now,
                    problem_id,
                ),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="problem",
                entity_id=problem_id,
                event_type="PROBLEM_SOLVED_CERTIFIED",
                payload={
                    "claim_id": claim_id,
                    "claim_version": int(claim["version"]),
                    "evidence_id": valid_ev["evidence_id"],
                },
                actor_id=human_actor_id,
                session_id="human-cli",
            )
            return {
                "problem_id": problem_id,
                "solved_claim_id": claim_id,
                "solved_claim_version": int(claim["version"]),
                "evidence_id": valid_ev["evidence_id"],
            }

    def approve_publication(
        self,
        *,
        problem_id: str,
        human_actor_id: str,
        claim_world_first: bool = False,
        attempt_id: str | None = None,
        expected_binding_hash: str | None = None,
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            self._require_human(conn, human_actor_id)
            prob = conn.execute(
                "SELECT * FROM problems WHERE problem_id = ?", (problem_id,)
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")
            from . import finalization
            finalization.approve(self, conn, problem_id, human_actor_id, claim_world_first, attempt_id, expected_binding_hash)
            if claim_world_first and prob["novelty_status"] != NoveltyStatus.POTENTIALLY_NOVEL_WITHIN_SCOPE.value:
                raise CertificationError(
                    f"Cannot claim world-first novelty when novelty_status={prob['novelty_status']!r}."
                )
            now = utc_now()
            conn.execute(
                """
                UPDATE problems
                SET publication_status = ?, publication_approved_by = ?, updated_at = ?
                WHERE problem_id = ?
                """,
                (PublicationStatus.APPROVED.value, human_actor_id, now, problem_id),
            )
            self.db.record_event(
                conn,
                problem_id=problem_id,
                entity_type="problem",
                entity_id=problem_id,
                event_type="PUBLICATION_APPROVED",
                payload={"claim_world_first": claim_world_first},
                actor_id=human_actor_id,
                session_id="human-cli",
            )
            return {
                "problem_id": problem_id,
                "publication_status": PublicationStatus.APPROVED.value,
                "approved_by": human_actor_id,
            }

    def attempt_external_publish(
        self, *, problem_id: str, actor_id: str, claim_world_first: bool = False
    ) -> dict[str, Any]:
        with self.db.read_tx() as conn:
            prob = conn.execute(
                "SELECT publication_status, novelty_status FROM problems WHERE problem_id = ?",
                (problem_id,),
            ).fetchone()
            if prob is None:
                raise NotFoundError(f"Problem not found: {problem_id}")
            if prob["publication_status"] != PublicationStatus.APPROVED.value:
                raise PermissionBoundaryError(
                    f"External publication blocked: publication_status={prob['publication_status']!r}."
                )
            if claim_world_first and prob["novelty_status"] != NoveltyStatus.POTENTIALLY_NOVEL_WITHIN_SCOPE.value:
                raise CertificationError(
                    f"World-first claim blocked: novelty_status={prob['novelty_status']!r}."
                )
            from . import finalization
            gate=finalization.require_publication(self,conn,problem_id,claim_world_first)
            return {"allowed": True, "problem_id": problem_id, "attempt_id":gate["attempt_id"],"binding_hash":gate["binding_hash"]}

    # ------------------------------------------------------------------
    # Skills Lifecycle (Versioned, Evaluated, Rollbackable)
    # ------------------------------------------------------------------
    def propose_skill_change(
        self,
        *,
        name: str,
        purpose: str,
        definition_text: str,
        actor_id: str,
        session_id: str,
        valid_conditions: str = "",
        inputs_spec: str = "",
        expected_outputs: str = "",
        resource_needs: str = "",
        failure_conditions: str = "",
        evaluation_notes: str = "",
    ) -> dict[str, Any]:
        now = utc_now()
        with self.db.write_tx() as conn:
            skill = conn.execute(
                "SELECT skill_id FROM skills WHERE name = ?", (name,)
            ).fetchone()
            if skill is None:
                skill_id = f"skl_{uuid.uuid4().hex[:10]}"
                conn.execute(
                    "INSERT INTO skills (skill_id, name, active_version, created_at) VALUES (?, ?, NULL, ?)",
                    (skill_id, name, now),
                )
                next_ver = 1
            else:
                skill_id = skill["skill_id"]
                max_v = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS mv FROM skill_versions WHERE skill_id = ?",
                    (skill_id,),
                ).fetchone()["mv"]
                next_ver = int(max_v) + 1

            sv_id = f"skv_{uuid.uuid4().hex[:10]}"
            conn.execute(
                """
                INSERT INTO skill_versions (
                    skill_version_id, skill_id, version, purpose, valid_conditions, inputs_spec,
                    expected_outputs, resource_needs, failure_conditions, definition_text,
                    evaluation_notes, status, actor_id, session_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sv_id,
                    skill_id,
                    next_ver,
                    purpose,
                    valid_conditions,
                    inputs_spec,
                    expected_outputs,
                    resource_needs,
                    failure_conditions,
                    definition_text,
                    evaluation_notes,
                    SkillVersionStatus.PROPOSED.value,
                    actor_id,
                    session_id,
                    now,
                ),
            )
            self.db.record_event(
                conn,
                problem_id=None,
                entity_type="skill",
                entity_id=skill_id,
                event_type="SKILL_PROPOSED",
                payload={"name": name, "version": next_ver, "skill_version_id": sv_id},
                actor_id=actor_id,
                session_id=session_id,
            )
            return {
                "skill_id": skill_id,
                "name": name,
                "version": next_ver,
                "status": SkillVersionStatus.PROPOSED.value,
            }

    def activate_skill_version(
        self, *, name: str, version: int, evaluation_notes: str, actor_id: str, session_id: str
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            skill = conn.execute(
                "SELECT skill_id, active_version FROM skills WHERE name = ?", (name,)
            ).fetchone()
            if skill is None:
                raise NotFoundError(f"Skill not found: {name}")
            sv = conn.execute(
                "SELECT skill_version_id FROM skill_versions WHERE skill_id = ? AND version = ?",
                (skill["skill_id"], int(version)),
            ).fetchone()
            if sv is None:
                raise NotFoundError(f"Skill version not found: {name} v{version}")

            conn.execute("UPDATE skill_versions SET status=? WHERE skill_id=? AND version<>? AND status=?", (SkillVersionStatus.SUPERSEDED.value,skill["skill_id"],int(version),SkillVersionStatus.ACTIVE.value))
            conn.execute(
                "UPDATE skill_versions SET status = ?, evaluation_notes = ? WHERE skill_id = ? AND version = ?",
                (SkillVersionStatus.ACTIVE.value, evaluation_notes, skill["skill_id"], int(version)),
            )
            conn.execute(
                "UPDATE skills SET active_version = ? WHERE skill_id = ?",
                (int(version), skill["skill_id"]),
            )
            self.db.record_event(
                conn,
                problem_id=None,
                entity_type="skill",
                entity_id=skill["skill_id"],
                event_type="SKILL_ACTIVATED",
                payload={"name": name, "version": int(version), "previous_version": skill["active_version"]},
                actor_id=actor_id,
                session_id=session_id,
            )
            return {"name": name, "active_version": int(version), "previous_version": skill["active_version"]}

    def rollback_skill(
        self, *, name: str, target_version: int, reason: str, actor_id: str, session_id: str
    ) -> dict[str, Any]:
        with self.db.write_tx() as conn:
            skill = conn.execute(
                "SELECT skill_id, active_version FROM skills WHERE name = ?", (name,)
            ).fetchone()
            if skill is None:
                raise NotFoundError(f"Skill not found: {name}")
            prev_active = skill["active_version"]
            target = conn.execute(
                "SELECT skill_version_id FROM skill_versions WHERE skill_id = ? AND version = ?",
                (skill["skill_id"], int(target_version)),
            ).fetchone()
            if target is None:
                raise NotFoundError(f"Target skill version not found: {name} v{target_version}")

            if prev_active is not None and int(prev_active) != int(target_version):
                conn.execute(
                    "UPDATE skill_versions SET status = ?, evaluation_notes = ? WHERE skill_id = ? AND version = ?",
                    (SkillVersionStatus.ROLLED_BACK.value, reason, skill["skill_id"], int(prev_active)),
                )
            conn.execute("UPDATE skill_versions SET status=? WHERE skill_id=? AND version<>? AND status=?", (SkillVersionStatus.SUPERSEDED.value,skill["skill_id"],int(target_version),SkillVersionStatus.ACTIVE.value))
            conn.execute(
                "UPDATE skill_versions SET status = ? WHERE skill_id = ? AND version = ?",
                (SkillVersionStatus.ACTIVE.value, skill["skill_id"], int(target_version)),
            )
            conn.execute(
                "UPDATE skills SET active_version = ? WHERE skill_id = ?",
                (int(target_version), skill["skill_id"]),
            )
            self.db.record_event(
                conn,
                problem_id=None,
                entity_type="skill",
                entity_id=skill["skill_id"],
                event_type="SKILL_ROLLED_BACK",
                payload={"name": name, "from_version": prev_active, "to_version": int(target_version), "reason": reason},
                actor_id=actor_id,
                session_id=session_id,
            )
            return {"name": name, "rolled_back_from": prev_active, "active_version": int(target_version)}
