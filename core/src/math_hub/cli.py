"""Human governance CLI and trusted Lean 4 verifier runner."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

from .db import HubDatabase, default_db_path
from .service import ResearchHubService
from .verifier import TrustedLeanVerifier


def _print(obj: Any) -> None:
    # JSON escapes preserve all Unicode even on legacy CP932 consoles.
    print(json.dumps(obj, ensure_ascii=True, indent=2))


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="backslashreplace")
            except Exception:
                pass
    parser = argparse.ArgumentParser(prog="math-hub", description="AI-Native Skills Math Research Hub CLI (Human Governance & Verifier)")
    parser.add_argument("--db", default=str(default_db_path()), help="Path to SQLite DB")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize DB and default actors (human, gpt, neon)")
    p_token = sub.add_parser("issue-token", help="Rotate an AI connection token (local administrator)")
    p_token.add_argument("--actor", required=True, choices=["gpt", "neon"])
    p_token.add_argument("--token-file", help="Write token to a new private local file instead of stdout")

    p_prob = sub.add_parser("add-problem", help="Register a math problem (Human only)")
    p_prob.add_argument("--title", required=True)
    p_prob.add_argument("--statement", required=True)
    p_prob.add_argument("--source", default="")
    p_prob.add_argument("--goal", default="")
    p_prob.add_argument("--budget", type=float, default=100.0)
    p_prob.add_argument("--human", default="human")

    p_align = sub.add_parser("certify-alignment", help="Certify original-problem alignment (Human only)")
    p_align.add_argument("--claim-id", required=True)
    p_align.add_argument("--version", type=int, required=True)
    p_align.add_argument("--status", required=True, choices=["UNVERIFIED", "PARTIAL", "CONDITIONAL", "SUFFICIENT", "MISALIGNED"])
    p_align.add_argument("--notes", default="")
    p_align.add_argument("--human", default="human")

    p_nov = sub.add_parser("update-novelty", help="Update novelty investigation status (Human only)")
    p_nov.add_argument("--problem-id", required=True)
    p_nov.add_argument("--status", required=True, choices=["UNINVESTIGATED", "KNOWN", "POTENTIALLY_NOVEL_WITHIN_SCOPE", "DEFERRED"])
    p_nov.add_argument("--evidence", default="")
    p_nov.add_argument("--human", default="human")

    p_sol = sub.add_parser("mark-solved", help="Certify problem resolution if all orthogonal gates pass (Human only)")
    p_sol.add_argument("--problem-id", required=True)
    p_sol.add_argument("--claim-id", required=True)
    p_sol.add_argument("--human", default="human")
    p_sol.add_argument("--attempt-id",required=True)
    p_sol.add_argument("--basis-hash",required=True)
    preview=sub.add_parser("preview-decision",help="Inspect exact immutable decision basis")
    preview.add_argument("--human",default="human")
    preview.add_argument("--problem-id",required=True)
    preview.add_argument("--attempt-id",required=True)
    preview.add_argument("--purpose",required=True,choices=["solve","publish"])
    preview.add_argument("--world-first",action="store_true")

    p_deferred = sub.add_parser("approve-deferred", help="Approve copy-only revalidation after external confirmation (Human only)")
    p_deferred.add_argument("--deferred-id",required=True)
    p_deferred.add_argument("--snapshot-hash",required=True)
    p_deferred.add_argument("--external-confirmation",required=True)
    p_deferred.add_argument("--human",default="human")
    p_pub = sub.add_parser("approve-publication", help="Approve external publication (Human only)")
    p_pub.add_argument("--problem-id", required=True)
    p_pub.add_argument("--world-first", action="store_true")
    p_pub.add_argument("--attempt-id", required=True)
    p_pub.add_argument("--binding-hash", required=True)
    p_pub.add_argument("--basis-hash",required=True)
    p_pub.add_argument("--human", default="human")

    p_ver = sub.add_parser("run-verifier", help="Run the trusted Lean 4 verification worker")
    p_ver.add_argument("--once", action="store_true", help="Process at most one queued job and exit")
    p_ver.add_argument("--poll", type=float, default=2.0, help="Polling interval in seconds")
    p_ver.add_argument("--parallel",type=int,choices=(1,2),default=1,help="Maximum concurrent verifications; RAM reservations still apply")

    p_ver.add_argument("--drain-file", help="Stop after current stage/wave when this operator file exists")

    p_st = sub.add_parser("status", help="Show problem state or list problems")
    p_st.add_argument("--problem-id", default=None)

    args = parser.parse_args()
    if args.cmd == "run-verifier":
        from .verifier import require_full_hash_startup
        if args.parallel != 1:
            parser.error("This release requires serial verification (--parallel 1)")
        try:
            require_full_hash_startup()
        except Exception as exc:
            print("Verifier startup refused: "+str(exc),file=sys.stderr)
            raise SystemExit(78) from None
    db = HubDatabase(args.db)
    svc = ResearchHubService(db)

    if args.cmd == "init":
        issued = {}
        for actor, label, role in (("human", "Human Researcher", "HUMAN"), ("gpt", "GPT", "AI"), ("neon", "Neon (Gemini)", "AI"), ("trusted-lean4-verifier", "Lean 4 Verifier", "TRUSTED_VERIFIER")):
            with db.read_tx() as conn:
                existing = conn.execute("SELECT actor_id FROM actors WHERE actor_id=?", (actor,)).fetchone()
            if existing is None:
                token = secrets.token_urlsafe(32)
                svc.register_actor(actor_id=actor, display_name=label, role=role, auth_token=token)
                if role == "AI":
                    issued[actor] = token
        _print({"status": "initialized", "db": str(db.db_path), "new_ai_tokens": issued})
    elif args.cmd == "issue-token":
        token = secrets.token_urlsafe(32)
        if args.token_file:
            output = Path(args.token_file)
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("x", encoding="utf-8") as handle:
                handle.write(token)
        svc.register_actor(actor_id=args.actor, display_name=args.actor, role="AI", auth_token=token)
        _print({"actor_id": args.actor, "token_file": str(output)} if args.token_file else {"actor_id": args.actor, "auth_token": token})
    elif args.cmd == "add-problem":
        _print(
            svc.create_problem(
                title=args.title,
                original_statement=args.statement,
                source_ref=args.source,
                goal=args.goal,
                budget_limit=args.budget,
                human_actor_id=args.human,
            )
        )
    elif args.cmd == "certify-alignment":
        _print(
            svc.certify_alignment(
                claim_id=args.claim_id,
                expected_claim_version=args.version,
                alignment_status=args.status,
                notes=args.notes,
                human_actor_id=args.human,
            )
        )
    elif args.cmd == "update-novelty":
        _print(
            svc.update_novelty(
                problem_id=args.problem_id,
                novelty_status=args.status,
                evidence=args.evidence,
                human_actor_id=args.human,
            )
        )
    elif args.cmd=="preview-decision":
        _print(svc.preview_decision(problem_id=args.problem_id,human_actor_id=args.human,
            purpose=args.purpose,attempt_id=args.attempt_id,claim_world_first=args.world_first))
    elif args.cmd == "mark-solved":
        _print(
            svc.mark_problem_solved(
                attempt_id=args.attempt_id,expected_basis_hash=args.basis_hash,
                problem_id=args.problem_id,
                claim_id=args.claim_id,
                human_actor_id=args.human,
            )
        )
    elif args.cmd == "approve-deferred":
        from .adversarial import approve_deferred
        _print(approve_deferred(svc,deferred_id=args.deferred_id,expected_snapshot_hash=args.snapshot_hash,external_confirmation=args.external_confirmation,human_actor_id=args.human))
    elif args.cmd == "approve-publication":
        _print(
            svc.approve_publication(
                expected_basis_hash=args.basis_hash,
                problem_id=args.problem_id,
                human_actor_id=args.human,
                claim_world_first=args.world_first,
                attempt_id=args.attempt_id,
                expected_binding_hash=args.binding_hash,
            )
        )
    elif args.cmd == "run-verifier":
        os.environ["MATH_HUB_VERIFIER_PARALLEL"]=str(args.parallel)
        verifier = TrustedLeanVerifier(db)
        drain = Path(args.drain_file) if args.drain_file else None
        def stopping(): return drain is not None and drain.exists()
        if args.once:
            if drain is not None and drain.exists():
                _print({"status":"drained"})
                return
            from .memory_budget import stage_parallelism
            with stage_parallelism(1):
                res = verifier.process_next_job(stop_requested=stopping)
            _print(res or {"status": "no_queued_jobs"})
        else:
            from .prechecks import process_next
            from .exclusive_resources import SerialScheduler, AdaptiveScheduler, has_pending_stages
            scheduler = SerialScheduler() if args.parallel == 1 else AdaptiveScheduler()
            from .queue_observe import deferred
            def guarded(call, kind):
                def run(**kw):
                    if stopping():
                        return None
                    ceiling = serial_tier_ceiling() if args.parallel == 1 else None
                    if not lane_pending(db, kind, kw.get("resource_filter"), ceiling):
                        return None
                    return None if stopping() else call(
                        stop_requested=stopping, tier_ceiling=ceiling, **kw)
                return run
            print(f"[trusted-lean4-verifier] watching {db.db_path} (poll={args.poll}s)...", flush=True)
            from .auto_lean import Intake
            intake = Intake(svc, grace_seconds=30)
            from .wal_maintenance import keep_wal
            from .io_pressure import monitor, disk_busy, serial_tier_ceiling
            from .exclusive_resources import lane_pending
            from concurrent.futures import ThreadPoolExecutor
            from .formal_route import Slot
            with keep_wal(db) as verifier_active, monitor(db), ThreadPoolExecutor(max_workers=2) as pool:
                slot=Slot(pool,verifier,stopping)
                while drain is None or not drain.exists():
                    if not stopping():
                        intake.poll(stopping)
                    if stopping(): break
                    if slot.future is None and not has_pending_stages(db):
                        time.sleep(args.poll)
                        continue
                    if drain is not None and drain.exists(): break
                    verifier_active.set()
                    try:
                        remote = slot.advance()
                        if remote is not None:_print(remote)
                        if disk_busy():
                            deferred(db,"disk_busy")
                            time.sleep(min(args.poll,2.0))
                            continue
                        def step():
                            return scheduler.step(guarded(verifier.process_next_job, "verify"),
                                                  guarded(lambda **kw: process_next(db, **kw), "precheck"))
                        result = slot.alongside(step, _print)
                    finally:
                        if slot.future is None:verifier_active.clear()
                    results = (result if args.parallel == 2 else ([] if result is None else [result]))
                    for item in results: _print(item)
                    if not results: time.sleep(args.poll)
                if slot.future is not None:
                    from concurrent.futures import wait
                    wait([slot.future])
                    _print(slot.advance())
    elif args.cmd == "status":
        if args.problem_id:
            _print(svc.read_state(args.problem_id, compact=False))
        else:
            _print(svc.list_problems())


if __name__ == "__main__":
    main()
