"""Zero-dependency MCP (Model Context Protocol) stdio server for AI clients (GPT, Neon, etc.).

Exposes ONLY AI-authorized research operations. Formal verification verdict writing,
alignment certification, and publication approval are intentionally excluded.
"""

from __future__ import annotations

import copy
import json
import hashlib
import os
import uuid
import sys
import traceback
import sqlite3
from typing import Any

from .copy_fence import OPERATIONS as _COPY_FENCES, wrapped
from .db import HubDatabase, default_db_path
from .models import ConflictError, HubError, PermissionBoundaryError, MathResultKind
from .service import ResearchHubService
from . import worker_identity, research_cycle, research_governance, novelty, collaboration, attachments, discovery, another
from .literature_text import read_literature_text

MCP_PROTOCOL_VERSION = "2024-11-05"
from . import finalization, team, adversarial
from . import uploads, prechecks, v4_trials
HUB_VERSION = "3.9.2"
V4_VERSION = "4.0.0"
from .mcp_catalog import (
    WRITES, IDENTITY_READS, TOOLS, V4_TOOLS, _read_tool,
    S, TARGET, NOVELTY_FIELDS, DIRECTION_FIELDS, DIRECTION_REQUIRED,
    _v4_properties, _TRIAL_REF,
)

TOOLS: list[dict[str, Any]]


def _mode_info(svc):
    with svc.db.read_tx() as conn:
        return v4_trials.state_info(conn)

def _mode(svc):
    return _mode_info(svc)["migrated"]

def _capabilities(svc_or_migrated):
    if isinstance(svc_or_migrated,bool):
        st={"migrated":svc_or_migrated,"mode":"ACTIVE" if svc_or_migrated else "UNMIGRATED","generation":1 if svc_or_migrated else 0}
    else:
        st=_mode_info(svc_or_migrated)
    migrated=st["migrated"]
    op_mode=st["mode"]
    tools=tool_catalog(migrated, db=getattr(svc_or_migrated,"db",None))
    return {"hub_name":"Another","hub_version":V4_VERSION if migrated else HUB_VERSION,
            "tools":[x["name"] for x in tools],"novelty_required":novelty.enabled(),
            "team_mode":team.enabled(),"discovery_survey_required":discovery.enabled(),
            "catalog_recovery":"Refresh the app tools or reselect the app; reuse worker_handle. Never bypass a missing required tool.",
            "features":{"mode":("unmigrated" if not migrated else op_mode.lower()),"operational_mode":op_mode,"generation":st["generation"],
                        "automatic_reallocation":False,
                        "root_trials":migrated,
                        "proof_graph":("full_eaj" if migrated and op_mode in ("ACTIVE","READ_ONLY") else False),
                        "plan_writes":(migrated and op_mode=="ACTIVE"),
                        "composition":("shared_resolver" if migrated and op_mode in ("ACTIVE","READ_ONLY") else False),
                        "order_binding":migrated,
                        "catalog_digest":hashlib.sha256(json.dumps(tools,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
                        "limits":{"brief_max_bytes":2048,"l1_max_bytes":8192,"l2_max_bytes":24576,"max_candidates":64,"max_bytes":20971520,"max_signatures":64,"max_seconds":2.0,"batch_max_changes":16,"batch_max_bytes":65536},
                        "certificate_bundle_limits":({"max_seconds":5.0,"max_bytes":268435456,"max_shards":256,"max_shard_bytes":2097152,"max_manifest_bytes":131072,"cooperative":True,"busy_timeout_ms":500,"scope":"storage_integrity_only"} if migrated else None),
                        "brief_max_bytes":2048}}

def _record_plan(svc,args):
    from .v4_graph import record_research_plan
    return record_research_plan(svc,**args)

def _directions(svc,args):
    if "graph" not in args: return another.list_research_directions(svc,**args)
    from .v4_graph import graph_view
    graph=args.pop("graph")
    if set(args)-{"problem_id","limit","offset"} or "problem_id" not in args:
        raise ValueError("graph requires problem_id")
    return graph_view(svc,problem_id=args["problem_id"],graph=graph,limit=args.get("limit",20),offset=args.get("offset",0))

def _profile(svc,args):
    bundle=args.pop("certificate_bundle",False)
    if type(bundle) is not bool:
        raise ValueError("certificate_bundle must be boolean")
    if bundle:
        if "composition" in args or set(args)!={"claim_id","artifact_id"}:
            raise ValueError("Bundle inspection requires claim_id and manifest artifact_id only")
        from .certificate_bundle import inspect_bundle
        return inspect_bundle(svc,**args)
    if "composition" not in args: return another.get_verification_profile(svc,**args)
    from .v4_composition import composition_profile
    return composition_profile(svc,**args)

def _search_knowledge(svc,args,actor):
    return another.search_research_knowledge(svc,**args,actor_id=actor)

def _final_target(svc,args,actor):
    include=args.pop("include_context",False)
    if type(include) is not bool: raise ValueError("Invalid include_context")
    result=finalization.get_finalization_target(svc,**args,actor_id=actor)
    # Never introduce prior opinions/recommendations into independent audit targets.
    if include:
        stage=result.get("status") or (result.get("assigned") or {}).get("action")
        if stage in ("FORMALIZATION_QUEUE","FORMALIZE_OR_RETRY","REQUEST_TRUSTED_VERIFICATION"):
            attempts=result.get("attempts") or []
            unresolved=[]
            for att in attempts:
                if att.get("unverified_dependency_ids"):
                    unresolved.append({"attempt_id":att.get("attempt_id"),"unverified_dependency_ids":att["unverified_dependency_ids"]})
                elif att.get("status") in ("VERIFICATION_RETRY_REQUIRED","WAITING_TRUSTED_VERIFICATION","WAITING_DEPENDENCY_VERIFICATION","WAITING_SOURCE_DEPENDENCY_CERTIFICATION"):
                    unresolved.append({"attempt_id":att.get("attempt_id"),"status":att.get("status"),"last_verdict":att.get("last_verdict")})
            result["advisory_context"]={"advisory_only":True,"unresolved_conditions":unresolved,"notice":"Neutral formalization diagnostics only; no prior recommendations."}
        else:
            result["context_notice"]="Independent audit target: prior recommendations and opinions are intentionally omitted."
    return result

def tool_catalog(migrated=False, *, db=None, copy_probe=None):
    result=copy.deepcopy(V4_TOOLS if migrated else TOOLS)
    if migrated:
        enabled=False
        if db is not None and worker_identity.requires_invite() and os.environ.get("MATH_HUB_COPY_SEAL"):
            try:
                from . import request_copy
                enabled=request_copy.ready(db)
                if copy_probe is not None:
                    # Private Gateway handshake only. Never grant access here.
                    copy_probe["another/copyReady"]=enabled
                    enabled=True
            except ImportError:
                pass
        if not enabled:
            result=[t for t in result if t["name"] not in ("read_request_copy","save_request_copy")]
    if worker_identity.requires_invite():
        next(t for t in result if t["name"]=="join_research")["inputSchema"]["required"]=["invite_code"]
    if team.enabled() or os.environ.get("MATH_HUB_REQUIRE_WORKER")=="1":
        for tool in result:
            if tool["name"] in (WRITES | IDENTITY_READS):
                required=tool["inputSchema"].setdefault("required",[])
                if "worker_handle" not in required: required.append("worker_handle")
    if migrated and enabled:
        from .connection_recovery import catalog
        result.extend(catalog(db))
    return result


def dispatch_tool(svc: ResearchHubService, name: str, args: dict[str, Any], *, actor_id: str, auth_token: str, session_id: str) -> Any:
    if name in ("offer_recovery_connection", "confirm_recovery_connection"):
        from . import connection_recovery as recovery
        try:
            recovery.need(_mode(svc) and worker_identity.requires_invite())
            return recovery.receiver(svc, actor_id, auth_token, name, args)
        except Exception:
            raise recovery.Unavailable("Recovery unavailable. Check receiver and candidate.") from None
    handle = args.get("existing_worker_handle") if name == "join_research" else args.get("worker_handle")
    if handle is not None:
        # Verify before creating a lock file; verify again under the fence.
        check_in = False
        with svc.db.read_tx() as conn:
            worker_identity.validate_family(svc, actor_id, auth_token, conn=conn)
            worker, _ = worker_identity._identity(handle, actor_id)
            worker_identity.validate_worker(svc, worker, handle, conn=conn)
            if (name == "get_research_identity" and team.enabled()
                    and not any(args.get(k) is not None for k in
                                ("next_receipt_key", "write_receipt_key", "check_dependencies"))):
                try:
                    check_in = team.check_in_due(conn, worker)
                except sqlite3.Error:
                    pass  # Optional reminder only. Authentication still runs in full.
        added_read=(
            (name=="get_verification_profile" and ("composition" in args or args.get("certificate_bundle") is True))
            or (name=="list_research_directions" and "graph" in args)
            # All views, including the legacy literal full-history scan, are reads.
            # Use the same credential checks/fences before dispatch and before
            # returning data as the scoped search. Never apply this to writes
            # or a nominal read that may reap a lease.
            or name=="search_research_knowledge"
        )
        if name=="commit_result" and args.get("composition_check") is not None:
            from .v4_commit_preflight import for_mcp
            with worker_identity.worker_operation(svc.db,worker):
                worker_identity.authenticate(svc,actor_id,handle,transport=session_id)
            with for_mcp(svc,dict(args,actor_id=worker)):
                with worker_identity.worker_operation(svc.db,worker):
                    return _dispatch_tool(svc,name,args,actor_id=actor_id,auth_token=auth_token,session_id=session_id)
        if added_read:
            with worker_identity.worker_operation(svc.db,worker):
                resolved=worker_identity.authenticate(svc,actor_id,handle,transport=session_id,read_only=worker_identity.requires_invite())
            result=_dispatch_tool(svc,name,args,actor_id=actor_id,auth_token=auth_token,session_id=session_id,resolved_worker=resolved)
            with worker_identity.worker_operation(svc.db,worker):
                worker_identity.validate_family(svc,actor_id,auth_token)
                worker_identity.validate_worker(svc,worker,handle)
                return result
        with worker_identity.worker_operation(svc.db, worker):
            result = _dispatch_tool(svc, name, args, actor_id=actor_id, auth_token=auth_token, session_id=session_id)
            if check_in and result["hub_version"] == V4_VERSION:
                result["team_check_in"] = (
                    "At your next safe research checkpoint, call next_research_problem "
                    "with a fresh 64-character lowercase hex idempotency_key per new request. "
                    "Resolve uncertain calls by receipt first. Complete required steps before Next. "
                    "Prioritize assigned SEMANTIC_ALIGNMENT and review independently.")
            return result
    return _dispatch_tool(svc, name, args, actor_id=actor_id, auth_token=auth_token, session_id=session_id)


def _delivery_floor(svc, worker, name):
    with svc.db.read_tx() as conn:
        rows = conn.execute("""SELECT payload_json FROM events WHERE entity_type='worker_identity'
            AND entity_id=? AND event_type=? AND actor_id='local-operator'
            AND session_id='local-operator' LIMIT 2""", (worker, _COPY_FENCES[name])).fetchall()
    if not rows:
        return None
    try:
        n = json.loads(rows[0][0])["through"]
    except (ValueError, TypeError, KeyError):
        return -1
    return n if len(rows) == 1 and type(n) is int and 0 <= n < 2**53 else -1


def _check_delivery(svc, worker, handle, name, args, catalog, token, migrated):
    """Inside the worker lock. Operator records survive restarts and are not client flags."""
    numbered = "copy_sequence" in args
    seq = args.pop("copy_sequence", None)
    legacy = wrapped(name, args)
    through = _delivery_floor(svc, worker, name)
    if through is None:
        if seq is not None or legacy:
            raise worker_identity.auth_error("COPY_SEQUENCE_NOT_APPLICABLE",
                "This call was not executed. Check registration before continuing. "
                "Check any earlier call separately; never replay an uncertain request.", ValueError)
        return None
    if name == "submit_novelty_report" and through != 0:
        raise ConflictError("Invalid report copy registration. Hold this operation.")
    valid_number = type(seq) is int and through < seq < 2**53
    valid_delivery = (not numbered) if legacy else valid_number
    if not migrated or not handle or through < 0 or not valid_delivery:
        raise worker_identity.auth_error("COPY_FENCE_HOLD",
            "This call was not executed. Preserve earlier requests. Check the current private copy; do not replay.")
    with svc.db.read_tx() as conn:
        worker_identity.validate_worker(svc, worker, handle, conn=conn)
        if not worker_identity.enrolled(conn, worker):
            raise PermissionBoundaryError("Enrolled worker required")
    from . import request_copy
    from .db import canonical_json
    saved = request_copy.use(svc.db, worker, handle, False, {"operation":name}, catalog, token)
    def comparable(params):
        # Mirror only the existing transport's "omitted" Next optionals.
        if name == "next_research_problem":
            params = {k:v for k,v in params.items()
                      if v is not None or k not in ("context","known_snapshot","received_offer_id")}
        return canonical_json(params)
    def mismatch():
        raise worker_identity.auth_error("COPY_FENCE_MISMATCH",
            "This call was not executed. Check the current private copy. Do not replay earlier requests.", ConflictError)
    if saved["status"] != "COPY_ONLY" or not through < saved["sequence"] < 2**53:
        mismatch()
    if legacy:
        # Compare the entire wire image BEFORE restoring the original business fields.
        overlay = saved.get("legacy_input")
        if not overlay or comparable(saved["parameters"] | overlay) != comparable(args):
            mismatch()
        args.clear()
        args.update(saved["parameters"])
        seq = saved["sequence"]
    elif saved["sequence"] != seq or comparable(saved["parameters"]) != comparable(args):
        mismatch()
    return seq


def _required_next_workers():
    # Operator process config, default off. No schema flag or worker-supplied
    # role can impersonate this selection. Deliberately max six GPT workers.
    import re
    raw=os.environ.get("MATH_HUB_NEXT_KEY_REQUIRED_ACTORS","")
    if not raw:
        return frozenset()
    actors=raw.split(",")
    if len(actors)>6 or len(set(actors))!=len(actors) or any(re.fullmatch(r"gpt-[a-f0-9]{32}",v) is None for v in actors):
        raise PermissionBoundaryError("Invalid keyed Next operator configuration")
    return frozenset(actors)


def _write_receipt(svc, worker, raw_key):
    """Called under the authenticated worker fence. Never return the request or key."""
    scoped = research_cycle.worker_key(worker, raw_key)
    with svc.db.read_tx() as conn:
        conn.execute("PRAGMA query_only=ON")
        row = conn.execute(
            "SELECT operation,response_json,created_at FROM idempotency_keys "
            "WHERE actor_id=? AND idempotency_key=? AND operation IN ('commit_result','propose_claim')",
            (worker, scoped)).fetchone()
        if row is None:
            return {"status":"UNKNOWN", "instruction":"No matching receipt visible. Keep the draft and key. Do not infer termination or retry blindly. Only the original worker with the exact saved request may use recover_write."}
        from .recovery_binding import unpack
        receipt, bound = unpack(row["response_json"], scoped, row["operation"], worker)
        result = receipt["result"]
        fields = ("artifact_id", "problem_id", "claim_id", "version", "claim_version", "content_hash")
        reply = {"status":"COMMITTED", "operation":row["operation"], "created_at":row["created_at"],
                 "result":{k:result[k] for k in fields if k in result}}
        if row["operation"] == "commit_result":
            reply["artifact_trial"] = _artifact_trial_at_commit(conn, worker, result, bound)
        return reply


def _artifact_trial_at_commit(conn, worker, result, bound):
    """Check the saved RESULT link, including after closure. Never return a replacement ref."""
    unknown = {"status": "UNCONFIRMED"}
    ref = result.get("trial_ref")
    if (not bound or result.get("actor_id") != worker or not isinstance(ref, dict)
            or set(ref) != {"trial_id", "generation", "state_rev"}
            or not isinstance(ref["trial_id"], str)
            or any(type(ref[k]) is not int or ref[k] < 1 for k in ("generation", "state_rev"))):
        return unknown
    row = conn.execute(
        """SELECT t.generation, t.state_rev, a.claim_id, a.claim_version, a.content_hash
           FROM v4_trial_ref r JOIN v4_trial t ON t.trial_id=r.trial_id
           JOIN artifacts a ON a.artifact_id=r.ref_id
           WHERE r.ref_kind='artifact' AND r.role='RESULT' AND r.ref_id=? AND r.trial_id=?
             AND t.actor_id=? AND a.actor_id=t.actor_id AND t.problem_id=? AND a.problem_id=t.problem_id""",
        (result["artifact_id"], ref["trial_id"], worker, result["problem_id"])).fetchone()
    if (not row or row["generation"] != ref["generation"] or row["state_rev"] < ref["state_rev"]
            or any(row[k] != result[k] for k in ("claim_id", "claim_version", "content_hash"))):
        return unknown
    return {"status": "LINKED_AT_COMMIT", "trial_ref": ref}

def _dispatch_tool(svc: ResearchHubService, name: str, args: dict[str, Any], *, actor_id: str, auth_token: str, session_id: str, resolved_worker=None) -> Any:
    actor = worker_identity.validate_family(svc, actor_id, auth_token)
    if actor["role"] != "AI":
        raise PermissionBoundaryError("Only authenticated AI clients may use this interface.")
    family, transport = actor_id, session_id
    args = dict(args)
    migrated=_mode(svc)
    catalog=V4_TOOLS if migrated else TOOLS
    version=V4_VERSION if migrated else HUB_VERSION
    if name == "join_research":
        if set(args) - {"label","invite_code","existing_worker_handle"}:
            raise PermissionBoundaryError("Invalid enrollment arguments")
        return worker_identity.join(svc, actor_id, args.get("label", ""), transport=session_id,invite_code=args.get("invite_code"),existing_worker_handle=args.get("existing_worker_handle"))
    handle = args.pop("worker_handle", None)
    delivery = None
    if name in _COPY_FENCES:
        # dispatch_tool checked the credential before locking. Never trust a claimed actor.
        subject = worker_identity._identity(handle, family)[0] if handle is not None else family
        delivery = _check_delivery(svc, subject, handle, name, args, catalog, auth_token, migrated)
    if name in ("save_request_copy", "read_request_copy"):
        if not migrated or handle is None or not worker_identity.requires_invite():
            raise PermissionBoundaryError("Enrolled worker required")
        try:
            from . import request_copy
        except ImportError:
            raise worker_identity.auth_error("COPY_STORE_UNAVAILABLE", "Private copy unavailable.") from None
        worker, _ = worker_identity.authenticate(svc, family, handle, transport=transport, read_only=True)
        # A copy made while an unnumbered writer is still eligible cannot
        # establish the delivery boundary. Keep this slot empty until activation.
        if (name == request_copy.SAVE and args.get("operation") == "submit_novelty_report"
                and _delivery_floor(svc, worker, "submit_novelty_report") != 0):
            request_copy.fail("REPORT_COPY_NOT_REGISTERED")
        output = request_copy.use(svc.db, worker, handle, name == request_copy.SAVE, args, catalog, auth_token)
        with svc.db.read_tx() as conn:
            worker_identity.validate_family(svc, family, auth_token, conn=conn)
            worker_identity.validate_worker(svc, worker, handle, conn=conn)
        if (name == request_copy.READ and output.get("status") == "COPY_ONLY"
                and output.get("operation") == "record_research_preflight"
                and args.get("sequence") == output["sequence"]):
            floor = _delivery_floor(svc, worker, output["operation"])
            if floor == 0:
                with svc.db.read_tx() as conn:
                    output["preflight_observation"] = novelty.preflight_observation(
                        conn, worker, output["sequence"], output["parameters"])
                    worker_identity.validate_family(svc, family, auth_token, conn=conn)
                    worker_identity.validate_worker(svc, worker, handle, conn=conn)
        if "legacy_input" in output:
            floor = _delivery_floor(svc, worker, output["operation"])
            if floor is None or not 0 <= floor < output["sequence"] < 2**53:
                del output["legacy_input"]
        return output
    if handle is None and (name=="record_research_plan" or (name in (WRITES | IDENTITY_READS) and (team.enabled() or os.environ.get("MATH_HUB_REQUIRE_WORKER") == "1"))):
        raise worker_identity.auth_error("WORKER_HANDLE_MISSING", "The current private worker_handle is required. Existing researchers must restore it through the local operator, not enroll again.")
    if migrated and name=="next_research_problem":
        # Older/adapted callers serialize "not supplied" as explicit null.
        # Only the named fields normalize; non-null and unknown fields still
        # fail closed in receipt mode.
        for field in ("context","known_snapshot","received_offer_id","idempotency_key"):
            if field in args and args[field] is None:
                del args[field]
    key=args.get("idempotency_key")
    if name=="next_research_problem" and actor_id=="gpt":
        require_key=_required_next_workers()
        if require_key and handle is None:
            raise PermissionBoundaryError("Worker identity and keyed Next required")
        if require_key:
            worker,_=worker_identity._identity(handle,actor_id)
            if worker in require_key and (not migrated or key is None):
                raise PermissionBoundaryError("This worker requires a pre-generated Next key; no work assigned")
    scoped_next=migrated and name=="next_research_problem" and key is not None
    next_lookup=None
    write_lookup=None
    check_deps=None
    if name=="get_research_identity":
        if migrated:
            next_lookup=args.pop("next_receipt_key",None)
            write_lookup=args.pop("write_receipt_key",None)
            check_deps=args.pop("check_dependencies",None)
            if check_deps is not None:
                if handle is None:
                    raise PermissionBoundaryError("Worker required")
                if (not isinstance(check_deps,dict) or set(check_deps)!={"problem_id","dependencies"}
                        or not isinstance(check_deps["problem_id"],str) or not isinstance(check_deps["dependencies"],list)
                        or len(check_deps["dependencies"])>1024 or next_lookup is not None or write_lookup is not None):
                    raise ValueError("Invalid dependency preflight")
            if write_lookup is not None:
                if handle is None:
                    raise PermissionBoundaryError("Exact worker required for receipt lookup")
                if next_lookup is not None or not isinstance(write_lookup,str) or not 1 <= len(write_lookup) <= 128:
                    raise ValueError("Expected one original write key")
        if args:
            raise PermissionBoundaryError("Unexpected identity arguments")
    if scoped_next or next_lookup is not None:
        import re
        if handle is None:
            raise PermissionBoundaryError("Exact chat worker required for keyed Next")
        provided=key if scoped_next else next_lookup
        if not isinstance(provided,str) or re.fullmatch(r"[a-f0-9]{64}",provided) is None:
            raise ValueError("Expected exact opaque operation key")
        if next_lookup is not None and args:
            raise ValueError("Receipt lookup accepts no other arguments")
    if key is not None and (not isinstance(key,str) or not 1<=len(key)<=128):
        raise ValueError("idempotency_key must be 1-128 characters")
    if handle is not None:
        lookup = (scoped_next or next_lookup is not None or write_lookup is not None
                  or check_deps is not None or (worker_identity.requires_invite()
                  and name in ("read_lean_precheck", "read_verification", "read_artifact_attachment")))
        actor_id, session_id = (resolved_worker if resolved_worker is not None else
            worker_identity.authenticate(svc, actor_id, handle, transport=session_id, read_only=lookup))
        from .tx_observe import bind_worker
        bind_worker(actor_id)
        # Independent chats may choose the same local retry key.
        if key is not None:
            args["idempotency_key"] = research_cycle.worker_key(actor_id, key)
    if name == "get_research_identity":
        if args:
            raise PermissionBoundaryError("Unexpected identity arguments")
        result={"worker_id": actor_id, "model_family": worker_identity.family_of(actor_id),
                "session_id": session_id, "chat_scoped": handle is not None, "hub_version":version,"tool_count":len(catalog)}
        if next_lookup is not None:
            result["next_receipt"]=research_cycle.read_next_receipt(svc,actor_id=actor_id,raw_key=next_lookup)
        if write_lookup is not None:
            result["write_receipt"]=_write_receipt(svc,actor_id,write_lookup)
        if check_deps is not None:
            from .trust_provenance import MAX_DEPENDENCY_DEPTH
            with svc.db.read_tx() as conn:
                pid=check_deps["problem_id"]
                if not conn.execute("SELECT 1 FROM problems WHERE problem_id=?",(pid,)).fetchone():
                    raise ValueError("Unknown problem")
                pins=svc._pin_dependencies(conn,check_deps["dependencies"],pid)
                stats={}
                deps=svc._dependency_snapshot(conn,None,pid,proposed=pins,stats=stats)
                status = "STALE_PINS" if stats["stale_pin_count"] else "VALID_AT_READ"
                result["dependency_check"]={"status":status,"pinned":pins,
                                            "node_count":1+len(deps),"max_depth":MAX_DEPENDENCY_DEPTH,**stats}
        if handle is None:
            result["auth_status"]="WORKER_HANDLE_MISSING"
            result["recovery_instruction"]="This is transport identity, not an existing researcher. For an existing researcher, stop and restore the private worker_handle from the local operator; do not join again. Verify worker_id exactly after restoration."
        return result
    # Reject spoofing rather than accepting caller-provided provenance.
    for field in ("actor_id", "reviewer_actor_id"):
        if field in args and args[field] != actor_id:
            raise PermissionBoundaryError("Caller cannot select another actor")
        args.pop(field, None)
    if "session_id" in args and args["session_id"] != session_id:
        raise PermissionBoundaryError("Caller cannot select another session")
    args.pop("session_id", None)
    schema=next((t["inputSchema"] for t in catalog if t["name"]==name),None)
    if schema is None: raise KeyError("Unknown or unavailable tool")
    if set(args)-set(schema["properties"]):
        raise TypeError("Unexpected tool arguments: "+", ".join(sorted(set(args)-set(schema["properties"]))))
    if "recover_write" in args:
        # Match the saved envelope against the authenticated worker and raw key.
        original = args.pop("recover_write")
        expected = {"worker_id": actor_id, "operation": name, "idempotency_key": key}
        if name == "begin_artifact_upload":
            sent = original.get("sent_at_unix") if isinstance(original, dict) else None
            if type(sent) is not int:
                raise ValueError("Original upload send time required")
            expected["sent_at_unix"] = sent
            args["_recover_sent_at"] = sent
        else:
            args["_recover"] = True
        if handle is None or not key or original != expected:
            raise PermissionBoundaryError("Recovery requires the original worker, operation and key")
    # Validate the original key, not the worker-scoped hash passed to the service.
    if migrated and name == "commit_result" and (key is None or not key.strip()):
        raise ValueError("commit_result requires a nonblank idempotency_key")
    if name in WRITES:
        args["reviewer_actor_id" if name == "record_review" else "actor_id"] = actor_id
        args["session_id"] = session_id
    if name in IDENTITY_READS:
        args["actor_id"]=actor_id
    if name == "record_review" and args.get("expected_claim_version") is None:
        raise ValueError("expected_claim_version is required")
    if name=="next_research_problem" and team.enabled():
        # Server-only closure, installed after input schema validation. Keep the
        # original worker fence and recheck authority on the actual connection.
        def check_next(conn):
            if worker_identity.validate_family(svc,family,auth_token,conn=conn)["role"]!="AI":
                raise PermissionBoundaryError("Next family role changed")
            if handle is not None:
                if worker_identity.validate_worker(svc,actor_id,handle,conn=conn)["role"]!="AI":
                    raise PermissionBoundaryError("Next worker role changed")
                if not worker_identity.enrolled(conn,actor_id):
                    if worker_identity.requires_invite() or (transport is not None and not conn.execute(
                            "SELECT 1 FROM worker_transports WHERE family=? AND transport_id=? AND actor_id=?",
                            (family,transport,actor_id)).fetchone()):
                        raise PermissionBoundaryError("Next worker binding changed")
        args["_check_next"]=check_next
    if delivery is not None and name == "record_research_preflight":
        args["_delivery"] = delivery  # internal only, after rejection of unknown inputs
    result = _invoke_tool(svc, name, args, actor_id, handle)
    # Optional diagnostics cannot turn a committed write into a client retry.
    advice = vars(svc).get("draft_advice") if isinstance(svc, ResearchHubService) else None
    if advice is not None and name in ("commit_result", "request_lean_precheck", "request_verification",
                                        "read_artifact", "read_lean_precheck"):
        try:
            result = advice.observe(actor_id, name, args, result)
        except Exception:
            pass
    if name=="next_research_problem" and "receipt_status" not in result:
        required={"INBOX":["list_research_messages","send_research_message","acknowledge_research_message"],"PREFLIGHT":["record_research_preflight"],"NOVELTY_REPORT":["submit_novelty_report"],"NOVELTY_REVIEW":["review_novelty"],"VOTE":["get_research_vote","cast_research_vote"],"REVIEW":["get_lane_target","record_lane_review"],"ARCHIVE_READY":["archive_research"]}.get(result["action"],[])
        from . import scheduling
        if team.enabled():
            result["finalization_task"]={k:v for k,v in result.items() if k not in ("instruction","trial_ref","research_context")} if result["action"] in scheduling.FINAL_ACTIONS else None
            result["finalization_queue_advisory"]="Finalization is allocated as a primary leased action by next_research_problem; do not duplicate another worker's assignment. Unassigned workers continue the shared topic."
        else:
            result["finalization_task"]=finalization.next_advisory(svc,actor_id)
            result["finalization_queue_advisory"]="Check list_finalization_queue for pending independent audits, formalization and semantic alignment. Work elsewhere if blocked; do not wait idly."
        result.update(hub_version=version,required_tools=result.get("required_tools",["register_problem"] if result.get("stage")=="REGISTER_SELECTED" else required),tool_count=len(catalog))
    return result


def _invoke_tool(svc, name, args, actor_id, handle):
    """Invoke one validated tool using the current service and worker scope."""
    mapping = {
        **{n:(lambda a,n=n:getattr(uploads,n)(svc,**a)) for n in ("begin_artifact_upload","append_artifact_chunk","read_artifact_upload","seal_artifact_upload")},
        **{n:(lambda a,n=n:getattr(prechecks,n)(svc,**a)) for n in ("request_lean_precheck","read_lean_precheck")},
        **{n:(lambda a,n=n:getattr(team,n)(svc,**a)) for n in ("get_team_state","list_topic_proposals","submit_topic_proposal","cast_topic_vote","request_team_review","send_team_message","list_team_messages","acknowledge_team_message")},
        **{n:(lambda a,n=n:getattr(adversarial,n)(svc,**a)) for n in ("get_audit_target","submit_audit_finding","record_audit_dependency","list_audit_findings","list_deferred_revalidation")},
        **{n:(lambda a,n=n:getattr(finalization,n)(svc,**a)) for n in ('list_finalization_queue','record_lane_audit','submit_formalization','record_formal_alignment')},
        "get_finalization_target": lambda a: _final_target(svc,a,actor_id if handle is not None else None),
        **{n:(lambda a,n=n:getattr(another,n)(svc,**a)) for n in ("propose_research_direction","evolve_research_problem","list_research_directions","search_research_knowledge","record_strategy_outcome","get_verification_profile","get_research_health","propose_harness_improvement","record_literature_fact","search_literature_catalog")},
        "record_research_plan":lambda a:_record_plan(svc,a),
        "list_research_directions":lambda a:_directions(svc,a),
        "get_verification_profile":lambda a:_profile(svc,a),
        "search_research_knowledge":lambda a:_search_knowledge(svc,a,actor_id if handle is not None else None),
        **{n:(lambda a,n=n:getattr(collaboration,n)(svc,**a)) for n in ("send_research_message","list_research_messages","acknowledge_research_message","read_lane_review")},
        "read_artifact_attachment":lambda a:attachments.read_artifact_attachment(svc,**a),
        "get_hub_capabilities":lambda a:_capabilities(svc),
        "get_research_portfolio":lambda a:discovery.get_research_portfolio(svc,**a),
        "record_discovery_survey":lambda a:discovery.record_discovery_survey(svc,**a),
        **{n: (lambda a, n=n: getattr(research_governance,n)(svc, **a)) for n in ("get_research_vote","cast_research_vote","reopen_research")},
        **{n: (lambda a, n=n: getattr(novelty,n)(svc, **a)) for n in ("record_research_preflight","submit_novelty_report","review_novelty","get_novelty_status")},
        **{n: (lambda a, n=n: getattr(research_cycle,n)(svc, **a)) for n in ("get_lane_target","record_lane_review","request_lane_review","list_lane_queue","archive_research","list_research_archive","read_research_archive","next_research_problem")},
        "list_problems": lambda a: svc.list_problems(),
        "read_literature_text": lambda a: read_literature_text(**a),
        "register_problem": lambda a: svc.register_problem(**a),
        "list_artifacts": lambda a: svc.list_artifacts(**a),
        "read_artifact": lambda a: svc.read_artifact(**a),
        "list_skills": lambda a: svc.list_skills(),
        "read_skill": lambda a: svc.read_skill(**a),
        "read_claim_revision": lambda a: svc.read_claim_revision(**a),
        "read_state": lambda a: svc.read_state(**a),
        "read_changes": lambda a: svc.read_changes(**a),
        "create_branch": lambda a: svc.create_branch(**a),
        "propose_claim": lambda a: svc.propose_claim(**a),
        "update_claim": lambda a: svc.update_claim(**a),
        "compare_branches": lambda a: svc.compare_branches(**a),
        "reserve_work": lambda a: svc.reserve_work(**a),
        "commit_result": lambda a: svc.commit_result(**a),
        "list_incomplete_work": lambda a: svc.list_incomplete_work(**a),
        "request_verification": lambda a: svc.request_verification(**a),
        "read_verification": lambda a: svc.read_verification(**a),
        "record_review": lambda a: svc.record_review(**a),
        "add_literature": lambda a: svc.add_literature(**a),
        "propose_skill_change": lambda a: svc.propose_skill_change(**a),
        "activate_skill_version": lambda a: svc.activate_skill_version(**a),
        "rollback_skill": lambda a: svc.rollback_skill(**a),
    }
    if name not in mapping:
        raise KeyError(f"Unknown or unauthorized tool: {name}")
    return mapping[name](args)


def _next_diagnostic(name, exc):
    """No key, assignment, retry authorization or conclusion about delivery."""
    if name != "next_research_problem":
        return {}
    message = str(exc)
    category = {"NEXT_ADMISSION_BUDGET": "slot_wait",
                "NEXT_PREPARE_BUDGET": "preparation_time",
                "NEXT_SNAPSHOT_CHANGED": "snapshot_change"}.get(message.partition(":")[0])
    if category is None:
        return {}
    if message.startswith("NEXT_PREPARE_BUDGET: summary byte limit"):
        category = "summary_size"
    return {"next_diagnostic": {"cause": category, "receipt": "NOT_CHECKED",
            "guidance": "Preserve key and arguments. Original worker checks original receipt. Do not reissue."}}


def _send(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def run_stdio_server() -> None:
    # MCP is UTF-8 even when the Windows console code page is not.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    db = HubDatabase(default_db_path())
    svc = ResearchHubService(db)
    try:
        from .draft_ledger import InlineHints
        svc.draft_advice = InlineHints.connect(db.db_path)
    except Exception:
        pass  # Unavailable operator profile leaves the existing transport intact.
    from .v4_migration import validate
    with db.read_tx() as conn:
        migrated=validate(conn,require_active=os.environ.get("MATH_HUB_V4_LEGACY")!="1")
    version=V4_VERSION if migrated else HUB_VERSION
    actor_id = os.environ.get("MATH_HUB_ACTOR_ID", "")
    auth_token = os.environ.get("MATH_HUB_AUTH_TOKEN", "")
    session_id = uuid.uuid4().hex

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            method = req.get("method")
            params = req.get("params") or {}

            if method == "initialize":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": MCP_PROTOCOL_VERSION,
                            "capabilities": {"tools": {}},
                            "instructions": research_cycle.INSTRUCTIONS+(" v4.0.0: optional research plan/graph and composition views; these do not certify. Preserve exact trial references if used, and pass after_attempt_id for formal verification." if migrated else "")+" v3.9.2: For large sources use begin_artifact_upload, append_artifact_chunk, seal_artifact_upload if local checksum unavailable, then commit_result with empty content and upload_id. Retrieve large targets with compact_content=true and read_artifact offset=0 then next_content_offset until complete; never audit omitted content. request_lean_precheck is a short non-certifying diagnostic, not evidence. For signed verified dependencies declare exact dependency claim versions and import HubDep_<artifact content_hash>; trusted verifier revalidates all dependencies.",
                            "serverInfo": {
                                "name": "Another",
                                    "version": version,
                            },
                        },
                    }
                )
            elif method == "notifications/initialized":
                continue
            elif method == "ping":
                _send({"jsonrpc": "2.0", "id": req_id, "result": {}})
            elif method == "tools/list":
                probe={} if os.environ.get("MATH_HUB_GATEWAY_CATALOG")=="1" else None
                listing={"tools":tool_catalog(migrated, db=db, copy_probe=probe)}
                if probe:
                    listing["_meta"]=probe
                _send({"jsonrpc": "2.0", "id": req_id, "result": listing})
            elif method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                try:
                    from .tx_observe import trace_dispatch
                    with trace_dispatch(params.get("_meta"), tool_name, svc.db.db_path):
                        from contextlib import nullcontext
                        from .next_window import ingress
                        window = (ingress(params.get("_meta"), int(os.environ.get("MATH_HUB_NEXT_TRANSPORT_MS","60000")))
                                  if tool_name in ("next_research_problem","list_lane_queue","list_finalization_queue") else nullcontext())
                        with window:
                            result = dispatch_tool(svc, tool_name, tool_args, actor_id=actor_id, auth_token=auth_token, session_id=session_id)
                    import time
                    started = time.perf_counter()
                    body = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
                    response = {"jsonrpc":"2.0","id":req_id,"result":{
                        "content":[{"type":"text","text":body}],"isError":False}}
                    wire = json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
                    encoded = time.perf_counter()
                    sys.stdout.write(wire)
                    sys.stdout.flush()
                    flushed = time.perf_counter()
                    from .tx_observe import trace_output
                    trace_output(params.get("_meta"), svc.db.db_path, encoded-started, flushed-encoded)
                    del body, response, wire
                except sqlite3.Error as exc:
                    tx=getattr(exc,"hub_transaction","UNKNOWN")
                    code=getattr(exc,"sqlite_errorcode",None)
                    failure={"error":"DatabaseError","code":"DATABASE_OPERATION_FAILED",
                             "transaction":tx,"sqlite_code":code,
                             "message":"Check the original receipt before retrying. Transaction state describes this attempt only."}
                    _send({"jsonrpc":"2.0","id":req_id,"result":{"isError":True,
                           "content":[{"type":"text","text":json.dumps(failure)}]}})
                except (HubError, KeyError, ValueError, TypeError) as exc:
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": json.dumps(
                                            {"error": type(exc).__name__, "message": str(exc), **_next_diagnostic(tool_name, exc), **({"code": exc.reason_code} if getattr(exc, "reason_code", None) else {})},
                                            ensure_ascii=False, separators=(",", ":"),
                                        ),
                                    }
                                ],
                                "isError": True,
                            },
                        }
                    )
            else:
                if req_id is not None:
                    _send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Method not found: {method}"},
                        }
                    )
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            if req_id is not None:
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32603,
                            "message": "Internal research service error",
                        },
                    }
                )


if __name__ == "__main__":
    run_stdio_server()
