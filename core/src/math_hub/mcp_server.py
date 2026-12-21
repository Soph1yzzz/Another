"""Zero-dependency MCP (Model Context Protocol) stdio server for AI clients (GPT, Neon, etc.).

Exposes ONLY AI-authorized research operations. Formal verification verdict writing,
alignment certification, and publication approval are intentionally excluded.
"""

from __future__ import annotations

import json
import hashlib
import os
import uuid
import sys
import traceback
import sqlite3
from typing import Any

from .db import HubDatabase, default_db_path
from .models import HubError, PermissionBoundaryError, MathResultKind
from .service import ResearchHubService
from . import worker_identity, research_cycle, research_governance, novelty, collaboration, attachments, discovery, another
from .literature_text import read_literature_text

MCP_PROTOCOL_VERSION = "2024-11-05"
from . import finalization, team, adversarial
from . import uploads, prechecks, v4_trials
HUB_VERSION = "3.9.2"
V4_VERSION = "4.0.0"
WRITES = frozenset({"record_research_preflight","submit_novelty_report","review_novelty","request_lane_review", "cast_research_vote", "reopen_research", "record_lane_review", "archive_research", "next_research_problem", "register_problem", "create_branch", "propose_claim", "update_claim", "reserve_work", "commit_result", "request_verification", "record_review", "add_literature", "propose_skill_change", "activate_skill_version", "rollback_skill"})
WRITES = WRITES | {"send_research_message","acknowledge_research_message","record_discovery_survey"}
WRITES = WRITES | {"propose_research_direction","evolve_research_problem","record_strategy_outcome","record_literature_fact","propose_harness_improvement"}
WRITES = WRITES | {"record_lane_audit","submit_formalization","record_formal_alignment"}
WRITES = WRITES | {"submit_topic_proposal","cast_topic_vote","request_team_review","send_team_message","acknowledge_team_message","submit_audit_finding","record_audit_dependency"}
WRITES = WRITES | {"begin_artifact_upload","append_artifact_chunk","seal_artifact_upload","request_lean_precheck"}
WRITES = WRITES | {"record_research_plan"}
IDENTITY_READS = {"list_research_messages","list_team_messages","read_artifact_upload","read_lean_precheck"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_problems",
        "description": "List all math problems registered in the shared research hub.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "register_problem",
        "description": "Register a new unsolved problem or exact generated conjecture (direction_id, source_ref another:<direction_id>). If assigned DISCOVER, complete record_discovery_survey and pass discovery_survey_id for its exact selected candidate. No field quotas. Server-owned axioms are fixed; legacy research budget is accounting only, not a quota. Use stable idempotency key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "original_statement": {"type": "string"},
                "source_ref": {"type": "string"},
                "scope": {"type": "string"},
                "goal": {"type": "string"},
                "assumptions": {"type": "array", "items": {"type": "string"}},
                "discovery_survey_id": {"type":"string"},
                "direction_id": {"type":"string","description":"Exact generated conjecture direction ID; source_ref must be another:<direction_id>. Not an established open problem."},
                "idempotency_key": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["title", "original_statement", "idempotency_key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_state",
        "description": "Read the canonical state (problem, informational budget accounting, branches, claims, orthogonal statuses, active leases) for a problem. Budget is not a research quota.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "compact": {"type": "boolean", "default": True},
            },
            "required": ["problem_id"],
        },
    },
    {
        "name": "read_changes",
        "description": "Read append-only change events since a given event_id after reconnect.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "since_event_id": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 100},
            },
            "required": ["problem_id"],
        },
    },
    {
        "name": "create_branch",
        "description": "Create an independent research branch from the current problem version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "name": {"type": "string"},
                "hypothesis": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "parent_branch_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "required": ["problem_id", "name", "hypothesis", "actor_id", "session_id"],
        },
    },
    {
        "name": "propose_claim",
        "description": "Propose a new mathematical claim, lemma, proof candidate, or counterexample candidate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "title": {"type": "string"},
                "statement": {"type": "string"},
                "formal_statement": {"type": "string", "default": ""},
                "assumptions": {"type": "array", "items": {"type": "string"}},
                "dependencies": {"type": "array", "items": {"type": "string"}},
                "branch_id": {"type": "string"},
                "parent_claim_id": {"type": "string"},
                "math_result_kind": {"type": "string", "default": "UNDECIDED"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "required": ["problem_id", "title", "statement", "actor_id", "session_id"],
        },
    },
    {
        "name": "update_claim",
        "description": "Update a claim using optimistic CAS (expected_version). Can fork into a conflict branch on mismatch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim_id": {"type": "string"},
                "expected_version": {"type": "integer"},
                "statement": {"type": "string"},
                "formal_statement": {"type": "string"},
                "assumptions": {"type": "array", "items": {"type": "string"}},
                "dependencies": {"type": "array", "items": {"type": "string"}},
                "math_result_kind": {"type": "string"},
                "branch_on_conflict": {"type": "boolean", "default": False},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "required": ["claim_id", "expected_version", "actor_id", "session_id"],
        },
    },
    {
        "name": "compare_branches",
        "description": "Compare two research branches and their claims.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "branch_a": {"type": "string"},
                "branch_b": {"type": "string"},
            },
            "required": ["problem_id", "branch_a", "branch_b"],
        },
    },
    {
        "name": "reserve_work",
        "description": "Atomically reserve a work key lease with a fencing token; budget_amount is accounting only, not a problem quota.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "work_key": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "ttl_seconds": {"type": "integer", "default": 300},
                "budget_amount": {"type": "number", "default": 1.0},
                "idempotency_key": {"type": "string"},
            },
            "required": ["problem_id", "work_key", "actor_id", "session_id"],
        },
    },
    {
        "name": "commit_result",
        "description": "Commit an immutable artifact with optional lease verification and directly attached source, certificate, solver input, logs and reproduction files (combined decoded limit 512 KiB). Attachments are evidence, not verified verdicts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "kind": {"type": "string"},
                "title": {"type": "string"},
                "content": {"type": "string"},
                "upload_id": {"type":"string","description":"Optional completed resumable upload; set content to empty string and use stable idempotency key."},
                "claim_id": {"type": "string"},
                "expected_claim_version": {"type": "integer"},
                "branch_id": {"type": "string"},
                "metadata": {"type": "object"},
                "attachments": {"type":"array","maxItems":16,"items":{"type":"object","properties":{"filename":{"type":"string"},"kind":{"type":"string","enum":list(attachments.KINDS)},"encoding":{"type":"string","enum":["utf8","base64"]},"content":{"type":"string"}},"required":["filename","kind","encoding","content"],"additionalProperties":False}},
                "lease_id": {"type": "string"},
                "fencing_token": {"type": "integer"},
                "budget_spent": {"type": "number", "default": 0.0},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "required": ["problem_id", "kind", "title", "content", "actor_id", "session_id"],
        },
    },
    {
        "name": "list_incomplete_work",
        "description": "List active/expired leases and queued/running verification jobs for recovery.",
        "inputSchema": {
            "type": "object",
            "properties": {"problem_id": {"type": "string"}},
            "required": ["problem_id"],
        },
    },
    {
        "name": "request_verification",
        "description": "Enqueue an immutable Lean 4 artifact for independent verification by the trusted verifier worker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "claim_id": {"type": "string"},
                "artifact_id": {"type": "string"},
                "target_declaration": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "idempotency_key": {"type": "string"},
            },
            "required": [
                "problem_id",
                "claim_id",
                "artifact_id",
                "target_declaration",
                "actor_id",
                "session_id",
            ],
        },
    },
    {
        "name": "read_verification",
        "description": "Read paginated signed Lean evidence, or one job with its current resource retry state. Use next_offset for older evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "claim_id": {"type": "string"},
                "limit": {"type":"integer","minimum":1,"maximum":50},
                "offset": {"type":"integer","minimum":0},
            },
        },
    },
    {
        "name": "record_review",
        "description": "Record an independent review, back-translation check, or refutation check on a claim.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim_id": {"type": "string"},
                "kind": {"type": "string"},
                "reviewer_actor_id": {"type": "string"},
                "session_id": {"type": "string"},
                "method": {"type": "string"},
                "verdict": {"type": "string"},
                "notes": {"type": "string"},
                "disclosed_at": {"type": "string"},
            },
            "required": [
                "claim_id",
                "kind",
                "reviewer_actor_id",
                "session_id",
                "method",
                "verdict",
                "notes",
            ],
        },
    },
    {
        "name": "add_literature",
        "description": "Record a literature reference with source URL, scope checked, and relation to the problem.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "citation": {"type": "string"},
                "url": {"type": "string"},
                "reference_section": {"type": "string"},
                "relation_to_problem": {"type": "string"},
                "checked_scope": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
            },
            "required": [
                "problem_id",
                "citation",
                "url",
                "reference_section",
                "relation_to_problem",
                "checked_scope",
                "actor_id",
                "session_id",
            ],
        },
    },
    {
        "name": "propose_skill_change",
        "description": "Propose a new version of a mathematical research Skill (cannot modify goals, budgets, or verifier rules).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "purpose": {"type": "string"},
                "definition_text": {"type": "string"},
                "valid_conditions": {"type": "string", "default": ""},
                "inputs_spec": {"type": "string", "default": ""},
                "expected_outputs": {"type": "string", "default": ""},
                "resource_needs": {"type": "string", "default": ""},
                "failure_conditions": {"type": "string", "default": ""},
                "evaluation_notes": {"type": "string", "default": ""},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
            },
            "required": ["name", "purpose", "definition_text", "actor_id", "session_id"],
        },
    },
    {
        "name": "activate_skill_version",
        "description": "Activate an evaluated Skill version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "integer"},
                "evaluation_notes": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
            },
            "required": ["name", "version", "evaluation_notes", "actor_id", "session_id"],
        },
    },
    {
        "name": "rollback_skill",
        "description": "Rollback a regressed Skill to a previous version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "target_version": {"type": "integer"},
                "reason": {"type": "string"},
                "actor_id": {"type": "string"},
                "session_id": {"type": "string"},
            },
            "required": ["name", "target_version", "reason", "actor_id", "session_id"],
        },
    },
]


def _read_tool(name, description, properties, required=()):
    return {"name": name, "description": description, "inputSchema": {"type": "object", "properties": properties, "required": list(required)}}


TOOLS.extend([
    _read_tool("list_artifacts", "List immutable shared proof, note and result artifacts.", {"problem_id": {"type": "string"}, "limit": {"type": "integer"}, "offset": {"type": "integer"}}, ["problem_id"]),
    _read_tool("read_artifact", "Read an immutable artifact and its exact content and provenance.", {"artifact_id": {"type": "string"}}, ["artifact_id"]),
    _read_tool("list_skills", "List shared research Skills and active versions.", {}),
    _read_tool("read_skill", "Read a shared Skill version, defaulting to active version.", {"name": {"type": "string"}, "version": {"type": "integer"}}, ["name"]),
    _read_tool("read_claim_revision", "Read a historical claim revision.", {"claim_id": {"type": "string"}, "version": {"type": "integer"}}, ["claim_id", "version"]),
])
# Transport identity alone is insufficient if the host multiplexes chats.
TOOLS.extend([
    {"name": "join_research", "description": "Activate once per research chat with a private operator-issued invite_code. If you have an existing handle, pass existing_worker_handle to preserve identity. Reuse the returned worker_handle across reconnects. Do not share invitations or handles.",
     "inputSchema": {"type": "object", "properties": {"label": {"type": "string", "maxLength": 80},"invite_code":{"type":"string","maxLength":100},"existing_worker_handle":{"type":"string","maxLength":100}}, "additionalProperties": False}},
    {"name": "get_research_identity", "description": "Check the authenticated worker or legacy transport identity. Pass your worker_handle to confirm your persistent research identity.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
])
# Research-cycle tools: immutable candidate archive, independent lane gate and queue.
S = {"type":"string"}
TARGET = {"claim_id":S,"artifact_id":S}
NOVELTY_FIELDS = {"queries":{"type":"array","items":S,"minItems":2},"literature_ids":{"type":"array","items":S,"minItems":1},"baseline":S,"delta":S,"limitations":S}
TOOLS.extend([
    _read_tool("get_lane_target","Read exact claim, original problem, proof artifact, dependencies and hash to review.",TARGET, TARGET),
    _read_tool("record_lane_review","Independent review by a different researcher ID before closure (same or different model family; no fixed roles). Read get_lane_target first, assess every check, bind exact hash and report actual evidence methods (self-reported, not trusted certification).",{**TARGET,"expected_target_hash":S,"verdict":{"type":"string","enum":["ALIGNED","STALLED","MISALIGNED"]},"checks":{"type":"object","description":"Copy exactly get_lane_target.required_checks; include both audit-only keys for ADVERSARIAL_AUDIT, neither for DISCOVERY. Nonempty written findings.","properties":{k:{"type":"string","minLength":1,"maxLength":16000} for k in research_cycle.CHECKS+adversarial.AUDIT_CHECKS},"required":list(research_cycle.CHECKS),"additionalProperties":False,"oneOf":[{"maxProperties":len(research_cycle.CHECKS)},{"required":list(adversarial.AUDIT_CHECKS)}]},"methods":{"type":"object","properties":{k:S for k in research_cycle.METHODS},"additionalProperties":False}},["claim_id","artifact_id","expected_target_hash","verdict","checks"]),
    _read_tool("request_lane_review","Queue your immutable proof or stalled artifact for independent review; immediately call next_research_problem to work elsewhere.",{**TARGET,"expected_target_hash":S,"disposition":{"type":"string","enum":["PROOF_CANDIDATE","STALLED"]}},["claim_id","artifact_id","expected_target_hash","disposition"]),
    _read_tool("list_lane_queue","Read persistent review queue, including pending, archive-ready, revision-required and stale targets.",{"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}}),
    _read_tool("read_literature_text","Read paginated public arXiv, Erdos Problems, or commit-pinned Formal Papers metadata/notes/Lean text with source hash. Raw external Lean is untrusted and never executed. Check the original for equation/layout accuracy; never a novelty verdict.",{"url":S,"offset":{"type":"integer"},"limit":{"type":"integer"}},["url"]),
    _read_tool("archive_research","Save the reviewed result and open a research-direction vote. Never certifies mathematical truth. Call next_research_problem to vote.",{**TARGET,"expected_target_hash":S,"review_id":S,"disposition":{"type":"string","enum":["PROOF_CANDIDATE","STALLED"]}},["claim_id","artifact_id","expected_target_hash","review_id","disposition"]),
    _read_tool("list_research_archive","Read-only list of candidate/stalled research archives, never a solved-problem list.",{"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}}),
    _read_tool("read_research_archive","Read immutable complete proof, original statement, lane review and dependency revisions.",{"archive_id":S},["archive_id"]),
    _read_tool("next_research_problem","Return the assigned primary task, including finalization stages and CLOSURE_RECONSIDERATION. Handle persistent dialogue, prioritize mathematical value and independent review. Assigned finalization must not be treated as optional advice.",{}),
    _read_tool("record_research_preflight","Record actually searched prior work before beginning research. Use add_literature for exact sources; compare known bounds and scope. UNCERTAIN is allowed.",{"problem_id":S,"classification":{"type":"string","enum":list(novelty.BASELINES)},**NOVELTY_FIELDS},["problem_id","classification",*NOVELTY_FIELDS]),
    _read_tool("submit_novelty_report","Author's exact-target comparison of theorem and proof against prior results. Add your own literature records; do not claim established novelty.",{**TARGET,"expected_target_hash":S,"classification":{"type":"string","enum":list(novelty.CLASSES)},**NOVELTY_FIELDS},[*TARGET,"expected_target_hash","classification",*NOVELTY_FIELDS]),
    _read_tool("review_novelty","Independent researcher searches prior literature and compares exact proof target; record own citations, scope and limits. Conflicts yield UNCERTAIN.",{"report_id":S,"expected_target_hash":S,"classification":{"type":"string","enum":list(novelty.CLASSES)},**NOVELTY_FIELDS},["report_id","expected_target_hash","classification",*NOVELTY_FIELDS]),
    _read_tool("get_novelty_status","Read current problem preflight or exact claim/artifact novelty assessment. Never certifies novelty.",{"problem_id":S,**TARGET}),
    _read_tool("send_research_message","Send a persistent mathematical message to another researcher ID, pinned to an exact claim revision when applicable; replies must reference a received message. Not a certification or command.",{"problem_id":S,"recipient_id":S,"kind":{"type":"string","enum":list(collaboration.KINDS)},"body":S,"claim_id":S,"claim_version":{"type":"integer"},"reply_to":S,"idempotency_key":S},["problem_id","recipient_id","kind","body","idempotency_key"]),
    _read_tool("list_research_messages","List your own sent/received mathematical messages; use unread_only for inbox.",{"problem_id":S,"unread_only":{"type":"boolean"},"limit":{"type":"integer"},"offset":{"type":"integer"}}),
    _read_tool("acknowledge_research_message","Record receipt or explicit deferral; not resolution of a mathematical flaw. Use send_research_message with reply_to for a reply.",{"message_id":S,"disposition":{"type":"string","enum":["ACKNOWLEDGED","DEFERRED"]},"note":S},["message_id","disposition","note"]),
    _read_tool("read_lane_review","Read complete immutable Lane review findings and reported verification methods by review ID.",{"review_id":S},["review_id"]),
    _read_tool("read_artifact_attachment","Read exact immutable attachment bytes as base64, paginated by byte offset, with SHA-256.",{"artifact_id":S,"filename":S,"offset":{"type":"integer"},"limit":{"type":"integer"}},["artifact_id","filename"]),
    _read_tool("get_hub_capabilities","Report live server version and names of available research tools; if your client catalog is missing tools refresh/reselect the app and preserve worker_handle.",{}),
    _read_tool("get_research_portfolio","Read registered problem concentration by source family and declared mathematical discipline. Legacy field labels are unclassified. Advisory, not a merit ranking.",{}),
    _read_tool("record_discovery_survey","Record a comparison of 3-8 actually researched open problems across at least three fields and two source families. Select the highest mathematical value by zero-based index, or -1 for no selection; no field quotas. Register selected candidate with the survey ID.",{"candidates":{"type":"array","minItems":3,"maxItems":8,"items":{"type":"object","properties":{**{k:S for k in discovery.KEYS},"field":{"type":"string","enum":list(discovery.FIELDS)}},"required":list(discovery.KEYS),"additionalProperties":False}},"selected_index":{"type":"integer","minimum":-1},"rationale":S,"idempotency_key":S},["candidates","selected_index","rationale","idempotency_key"]),
    _read_tool("get_research_vote","Read the latest research-direction vote. Individual ballots remain secret until closing.",{"problem_id":S},["problem_id"]),
    _read_tool("cast_research_vote","Cast one immutable independent vote on continuing research, not mathematical truth.",{"round_id":S,"vote":{"type":"string","enum":["CONTINUE","ARCHIVE","ABSTAIN"]},"reason":{"type":"object","properties":{k:S for k in ("remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes")},"required":["remaining_question","promising_route","expected_mathematical_value","difference_from_failed_routes"],"additionalProperties":False}},["round_id","vote","reason"]),
    _read_tool("reopen_research","Propose reopening an archived unsolved problem with a substantive new route; opens a vote, never certifies a solution.",{"problem_id":S,"reason":S},["problem_id","reason"]),
])
DIRECTION_FIELDS = {"problem_id":S,"kind":{"type":"string","enum":list(another.DIRECTIONS)},"title":S,"statement":S,"rationale":S,"route":S,"uncertainty":S,"parent_direction_id":S,"related_problem_ids":{"type":"array","items":S,"maxItems":8},"idempotency_key":S}
DIRECTION_REQUIRED=("problem_id","kind","title","statement","rationale","route","uncertainty","idempotency_key")
TOOLS.extend([
    _read_tool("propose_research_direction","Propose a mathematical direction without registering a new problem. Advisory only.",DIRECTION_FIELDS.copy(),DIRECTION_REQUIRED),
    _read_tool("evolve_research_problem","Propose a derived conjecture with immutable source and optional parent direction; not an established open problem. Register exact title/statement with returned direction_id and source_ref only if worth pursuing.",DIRECTION_FIELDS.copy(),DIRECTION_REQUIRED),
    _read_tool("list_research_directions","Read shared proposed directions and generated conjecture lineage.",{"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}}),
    _read_tool("search_research_knowledge","Literal cross-problem search of claim revisions, artifacts, failed strategies, literature facts and skills; untrusted references.",{"query":S,"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}},["query"]),
    _read_tool("record_strategy_outcome","Record actual strategy and limitations using your own immutable artifact, including failures. Self-reported, not a proof verdict.",{"artifact_id":S,"strategy":S,"outcome":{"type":"string","enum":list(another.OUTCOMES)},"findings":S,"limitations":S,"transferable":S,"idempotency_key":S},["artifact_id","strategy","outcome","findings","limitations","transferable","idempotency_key"]),
    _read_tool("get_verification_profile","Inspect exact current target, independent Lane reviews and actual verifier signatures; reported methods remain distinct from formal evidence.",TARGET.copy(),TARGET),
    _read_tool("get_research_health","Read mathematical research portfolio, historical conflicts, pending work, verifier queue/resource delays and improvement proposals; no productivity score.",{}),
    _read_tool("propose_harness_improvement","Record a proposal for human review, never change code, policy, permissions or verifier rules.",{"title":S,"observation":S,"change_proposal":S,"evaluation_plan":S,"risks":S,"idempotency_key":S},["title","observation","change_proposal","evaluation_plan","risks","idempotency_key"]),
    _read_tool("record_literature_fact","Extract theorem/lemma/bound/method/open question or limitation from your own registered literature; cite exact section and scope, not certified.",{"lit_id":S,"kind":{"type":"string","enum":list(another.FACTS)},"statement":S,"locator":S,"limitations":S,"idempotency_key":S},["lit_id","kind","statement","locator","limitations","idempotency_key"]),
    _read_tool("search_literature_catalog","Search arXiv, Crossref or untrusted DeepMind FORMAL_PAPERS catalog. FORMAL_PAPERS: all, category:math, flag:disproof, flag:errata, flag:megatheorem, title terms or id:2601.00032 (exact lookup pins source commit). Flags are not findings. Read pinned metadata and original paper. Never send secrets.",{"provider":{"type":"string","enum":["ARXIV","CROSSREF","FORMAL_PAPERS"]},"query":S,"limit":{"type":"integer","minimum":1,"maximum":10},"offset":{"type":"integer","minimum":0,"maximum":100000}},["provider","query"]),
])
TOOLS.extend([
    _read_tool("list_finalization_queue","Persistent asynchronous queue. Archived candidates are not certified. Use after each research turn; never wait idly.",{"problem_id":S,"limit":{"type":"integer","minimum":1,"maximum":200},"offset":{"type":"integer","minimum":0}}),
    _read_tool("get_finalization_target","Get exact original, Lane review and hash, bounded newest-first attempt summaries. Fetch one exact historical formal target and evidence using attempt_id; paginate using next_attempt_offset. Use archive_id=\"assigned\" with your worker_handle to resolve your current lease.",{"archive_id":S,"attempt_id":{"type":"string","minLength":1,"description":"One exact attempt ID belonging to the archive; omit for summaries only."},"attempt_limit":{"type":"integer","minimum":1,"maximum":50},"attempt_offset":{"type":"integer","minimum":0}},["archive_id"]),
    _read_tool("record_lane_audit","Third independent researcher rechecks the exact Lane review and original candidate. Reject any error; immutable.",{"archive_id":S,"expected_target_hash":S,"expected_review_hash":S,"verdict":{"type":"string","enum":["PASS","REJECT"]},"checks":{"type":"object","description":"Copy exactly get_finalization_target.audit_checks; include both audit-only keys for ADVERSARIAL_AUDIT, neither for DISCOVERY. Each value must be a nonblank plain string (1-16000 characters). PASS or REJECT goes only in the top-level verdict.","properties":{k:{"type":"string","minLength":1,"maxLength":16000,"pattern":r"\S"} for k in finalization.AUDIT_CHECKS+adversarial.AUDIT_CHECKS},"required":list(finalization.AUDIT_CHECKS),"additionalProperties":False,"oneOf":[{"maxProperties":len(finalization.AUDIT_CHECKS)},{"required":list(adversarial.AUDIT_CHECKS)}]}},["archive_id","expected_target_hash","expected_review_hash","verdict","checks"]),
    _read_tool("submit_formalization","After Lane audit, bind an exact Lean artifact and formal claim to an archived source. Preserve source revision; a separate claim is allowed. Then request_verification; do other work.",{"archive_id":S,"expected_target_hash":S,"formal_claim_id":S,"formal_artifact_id":S,"expected_formal_hash":S},["archive_id","expected_target_hash","formal_claim_id","formal_artifact_id","expected_formal_hash"]),
    _read_tool("record_formal_alignment","Independent check of original problem versus exact kernel-proved statement, scope, assumptions, vacuity and proof direction. PASS never proves novelty.",{"attempt_id":S,"evidence_id":S,"expected_binding_hash":S,"verdict":{"type":"string","enum":["PASS","REJECT"]},"checks":{"type":"object","description":"Copy exactly get_finalization_target.alignment_checks; include both audit-only keys for ADVERSARIAL_AUDIT, neither for DISCOVERY. Nonempty written findings.","properties":{k:{"type":"string","minLength":1,"maxLength":16000} for k in finalization.ALIGNMENT_CHECKS+adversarial.AUDIT_CHECKS},"required":list(finalization.ALIGNMENT_CHECKS),"additionalProperties":False,"oneOf":[{"maxProperties":len(finalization.ALIGNMENT_CHECKS)},{"required":list(adversarial.AUDIT_CHECKS)}]}},["attempt_id","evidence_id","expected_binding_hash","verdict","checks"]),
])
for t in TOOLS:
    if t["name"] in ("propose_claim","update_claim"):
        t["inputSchema"]["properties"]["dependencies"]["description"]="Use claim_id@version for cross-problem references (e.g. clm_abc@1); same-problem bare IDs track current revision. Read exact revisions and artifacts; references do not certify truth."
    if t["name"]=="record_review":
        t["inputSchema"]["properties"]["expected_claim_version"]={"type":"integer"}
        t["inputSchema"]["required"].append("expected_claim_version")
# Actor and session identity are server-provided, not AI-controlled.
TOOLS.extend([
    _read_tool("get_team_state","Current team agenda and active researcher roster.",{}),
    _read_tool("list_topic_proposals","Read both competing proposals and election status.",{"election_id":S,"include_source":{"type":"boolean"}}),
    _read_tool("submit_topic_proposal","Assigned proposer only. Discovery candidate is {problem_id}, {survey_id} or {direction_id}; audit candidate needs exact title, statement, source_url, source_version, locator, proof_text, scope, assumptions array, field; source_kind optional ORIGINAL_PAPER or AI_FORMALIZATION (pinned Lean, source_version=commit). Explain curiosity, mathematical_value, route, uncertainty.",{"election_id":S,"mode":{"type":"string","enum":list(team.MODES)},"candidate":{"type":"object","properties":{**{k:S for k in ("problem_id","survey_id","direction_id","title","statement","source_url","source_version","locator","proof_text","scope")},"field":{"type":"string","enum":list(discovery.FIELDS)},"source_kind":{"type":"string","enum":["ORIGINAL_PAPER","AI_FORMALIZATION"]},"assumptions":{"type":"array","items":S}},"additionalProperties":False},"rationale":{"type":"object","properties":{k:S for k in ("curiosity","mathematical_value","route","uncertainty")},"required":["curiosity","mathematical_value","route","uncertainty"],"additionalProperties":False}},["election_id","mode","candidate","rationale"]),
    _read_tool("cast_topic_vote","One vote per frozen electorate member; ABSTAIN abstains. Majority chooses the team topic.",{"election_id":S,"proposal_id":S,"rationale":S},["election_id","proposal_id","rationale"]),
    _read_tool("request_team_review","Request team reconsideration after a reviewed progress/stalled archive.",{"problem_id":S,"reason":S},["problem_id","reason"]),
    _read_tool("send_team_message","Broadcast a question, insight or discussion to team; reply_to retains exact subject. Not certification.",{"election_id":S,"kind":{"type":"string","enum":list(team.KINDS)},"body":S,"idempotency_key":S,"reply_to":S,"claim_id":S,"claim_version":{"type":"integer"}},["election_id","kind","body","idempotency_key"]),
    _read_tool("list_team_messages","Paginated team discussion thread.",{"election_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}},["election_id"]),
    _read_tool("acknowledge_team_message","Acknowledge receipt without implying mathematical resolution.",{"message_id":S},["message_id"]),
    _read_tool("get_audit_target","Exact immutable published statement and source text/version/hash; optional blinded display omits title and URL only.",{"problem_id":S,"blinded":{"type":"boolean"}},["problem_id"]),
    _read_tool("submit_audit_finding","Bind a candidate to exact original excerpt and current claim/artifact before Lane. Distinguish theorem counterexample, local proof flaw, repair, faithful proof verification, inconclusive and no flaw found.",{**TARGET,"expected_source_hash":S,"classification":{"type":"string","enum":list(adversarial.KINDS)},"details":{"type":"object","properties":{k:S for k in ("locator","exact_excerpt","reasoning","counterexample_or_evidence","hypotheses_and_scope","limitations","proof_fidelity")},"required":["locator","exact_excerpt","reasoning","counterexample_or_evidence","hypotheses_and_scope","limitations","proof_fidelity"],"additionalProperties":False}},["claim_id","artifact_id","expected_source_hash","classification","details"]),
    _read_tool("record_audit_dependency","Record explicit literature-backed possible influence; no research invalidation.",{"target_hash":S,"problem_id":S,"lit_id":S,"relation":S},["target_hash","problem_id","lit_id","relation"]),
    _read_tool("list_audit_findings","Distinguish candidate, scoped observation and formally supported audit finding.",{"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}}),
    _read_tool("list_deferred_revalidation","Read copy-only tasks awaiting external mathematical confirmation and human approval; no changes to live research.",{"problem_id":S,"limit":{"type":"integer"},"offset":{"type":"integer"}}),
])
TOOLS.extend([
    _read_tool("begin_artifact_upload","Begin or resume a UTF-8 artifact upload up to 2 MiB. Supply exact byte count and SHA-256 if locally available; otherwise omit both and explicitly seal after the final chunk. Use returned next_offset. Commit with upload_id, empty content and stable idempotency key.",{"problem_id":S,"expected_bytes":{"type":"integer","minimum":1,"maximum":uploads.MAX_BYTES},"expected_sha256":S,"idempotency_key":S},["problem_id","idempotency_key"]),
    _read_tool("append_artifact_chunk","Append up to 24 KiB UTF-8 text at exact byte offset; identical retries are safe.",{"upload_id":S,"offset":{"type":"integer","minimum":0},"content":S},["upload_id","offset","content"]),
    _read_tool("read_artifact_upload","Read progress of your own upload; returns next byte offset.",{"upload_id":S},["upload_id"]),
    _read_tool("seal_artifact_upload","Explicitly seal an upload at the returned final byte offset. Server computes immutable SHA-256; then commit_result. Never seal until all chunks are sent.",{"upload_id":S,"expected_offset":{"type":"integer","minimum":1,"maximum":uploads.MAX_BYTES}},["upload_id","expected_offset"]),
    _read_tool("request_lean_precheck","Queue a bounded 60-second-per-attempt diagnostic compile of your own immutable artifact. Resource deferrals may requeue at 4/8/12 GiB; no evidence or claim status changes. For pinned core/Mathlib imports; use trusted verification for HubDep modules.",{"artifact_id":S,"target_declaration":S,"formal_statement":S},["artifact_id","target_declaration","formal_statement"]),
    _read_tool("read_lean_precheck","Read your non-certifying compile diagnostics, current memory tier and deferred retry metadata.",{"precheck_id":S},["precheck_id"]),
])
for tool in TOOLS:
    schema = tool["inputSchema"]
    properties=schema["properties"]
    name=tool["name"]
    schema["additionalProperties"]=False
    if name=="read_research_archive":
        properties["view"]={"type":"string","enum":["full","manifest","page"],"default":"full","description":"For browsing or checking a previously read archive use manifest (IDs, hash, sizes); for a fresh review read full or every exact page. Historical snapshot is not current certification."}
        properties["offset"]={"type":"integer","minimum":0}
        properties["limit"]={"type":"integer","minimum":1,"maximum":24000,"description":"Unicode character limit, not UTF-8 bytes; response can be larger in bytes."}
    if name=="read_artifact":
        properties["offset"]={"type":"integer","minimum":0,"description":"Character offset for bounded content pages; omit for legacy full response."}
        properties["limit"]={"type":"integer","minimum":1,"maximum":24000}
    if name in ("get_lane_target","get_finalization_target"):
        properties["compact_content"]={"type":"boolean","description":"Omit artifact bodies, preserve exact full-source hashes. Read every artifact page before reviewing."}
    if "math_result_kind" in properties:
        properties["math_result_kind"]={**properties["math_result_kind"],"enum":[v.value for v in MathResultKind]}
    if name=="read_changes":
        properties["limit"]={**properties["limit"],"minimum":1,"maximum":500}
    if name in ("list_research_directions","search_research_knowledge"):
        properties["limit"]={"type":"integer","minimum":1,"maximum":50}
        properties["offset"]={"type":"integer","minimum":0,"maximum":100000}
    if name=="search_research_knowledge": properties["query"]={"type":"string","minLength":1,"maxLength":300}
    if name=="record_discovery_survey":
        properties["selected_index"]={**properties["selected_index"],"maximum":7}
        properties["rationale"]={"type":"string","minLength":30,"maxLength":8000}
    if name in ("record_research_preflight","submit_novelty_report","review_novelty"):
        properties["queries"]={"type":"array","minItems":2,"maxItems":20,"uniqueItems":True,"items":{"type":"string","minLength":5,"maxLength":500}}
        properties["literature_ids"]={"type":"array","minItems":1,"maxItems":30,"uniqueItems":True,"items":{"type":"string","minLength":1}}
        for k in ("baseline","delta","limitations"): properties[k]={"type":"string","minLength":12,"maxLength":12000}
    if name=="search_literature_catalog":
        properties["offset"]={**properties["offset"],"description":"Nonzero offset is only supported for FORMAL_PAPERS."}
        schema["allOf"]=[{"if":{"properties":{"provider":{"enum":["ARXIV","CROSSREF"]}},"required":["provider"]},"then":{"properties":{"offset":{"maximum":0}}}}]
    if name=="cast_research_vote":
        properties["reason"]={**properties["reason"],"properties":{k:{"type":"string","minLength":1,"maxLength":4000} for k in properties["reason"]["properties"]}}
    if name=="reopen_research": properties["reason"]={"type":"string","minLength":1,"maxLength":4000}
    if name=="record_review":
        for k in ("kind","method","verdict","notes"): properties[k]={"type":"string","minLength":1,"maxLength":16000}
    if "idempotency_key" in schema["properties"]:
        schema["properties"]["idempotency_key"]={**schema["properties"]["idempotency_key"],"minLength":1,"maxLength":128}
    for key in ("actor_id", "reviewer_actor_id", "session_id"):
        schema["properties"].pop(key, None)
        if key in schema.get("required", []):
            schema["required"].remove(key)
    if tool["name"] != "join_research":
        schema["properties"]["worker_handle"] = {"type": "string", "description": "Your own chat's scoped handle from join_research. Reuse the same handle across reconnects; never invent or share handles."}


# Preserve exact v3.9.2 catalogue for an explicitly unmigrated compatibility DB.
import copy
V4_TOOLS=copy.deepcopy(TOOLS)
_v4_properties={t["name"]:t["inputSchema"]["properties"] for t in V4_TOOLS}
_TRIAL_REF={"type":"object","properties":{"trial_id":S,"generation":{"type":"integer","minimum":1},"state_rev":{"type":"integer","minimum":1}},"required":["trial_id","generation","state_rev"],"additionalProperties":False}
for _name in ("commit_result","record_strategy_outcome","submit_formalization"):
    _v4_properties[_name]["trial_ref"]=_TRIAL_REF
_v4_properties["next_research_problem"].update(
    context={"type":["string","null"],"enum":["off","brief",None],"description":"Optional. Omit or send null for off."},
    known_snapshot={"type":["integer","null"],"minimum":0,"description":"Optional known snapshot. Omit or send null if unknown."},
    received_offer_id={"type":["string","null"],"description":"Optional receipt for an offer you already received. Otherwise omit or send null."},
    idempotency_key={"type":["string","null"],"pattern":"^[a-f0-9]{64}$","description":"Optional operation key for a first authorized Next. Persist it before first send. To recover, do not repeat Next; read the exact receipt."},
)
_v4_properties["get_research_identity"]["check_dependencies"]={
    "type":["object","null"],"additionalProperties":False,
    "properties":{"problem_id":{"type":"string"},"dependencies":{"type":"array","items":S,"maxItems":1024}},
    "required":["problem_id","dependencies"],
    "description":"Read-only dependency preflight. No claim created. Revalidated at submission."}
_v4_properties["get_research_identity"]["write_receipt_key"]={
    "type":["string","null"],"minLength":1,"maxLength":128,
    "description":"Read your committed commit_result or propose_claim receipt by original key. UNKNOWN is inconclusive. Never retry automatically.",
}
_v4_properties["get_research_identity"]["next_receipt_key"]={
    "type":["string","null"],"pattern":"^[a-f0-9]{64}$",
    "description":"Read historical committed Next outcome for this exact key and authenticated researcher only. Optional. Never assigns work.",
}
_v4_properties["request_verification"]["after_attempt_id"]=S
for _name in ("request_verification","request_lean_precheck"):
    _v4_properties[_name].update(
        resource_mode={"type":"string","enum":["exclusive"],"description":"Optional bounded exclusive stage request; server admits resources and never guarantees success."},
        requested_memory_mb={"type":"integer","enum":[8192,12288,16384]},
        resource_reason={"type":"string","minLength":1,"maxLength":1000})
_v4_properties["commit_result"]["composition_check"]={"type":"object"}
_v4_properties["record_strategy_outcome"].update(scope={"type":"object"},close_as={"type":"string","enum":["continue","blocked","completed"]})
_v4_properties["get_verification_profile"]["composition"]={"type":"object"}
_v4_properties["get_verification_profile"]["certificate_bundle"]={"type":"boolean","description":"True: inspect a note manifest for this exact current claim revision. Manifest JSON fields: schema_version=1, total_bytes, sha256 (concatenated UTF-8 bytes), shards (ordered array of objects with artifact_id, size_bytes, sha256 (optional offset in bytes for compatibility)). Manifest and shards must be note artifacts by the same author, problem and claim revision. Max manifest 128 KiB, shard 2 MiB, 256 shards and 256 MiB aggregate. Storage integrity only for the initial read snapshot, not subsequent updates; no mathematical verification. This mode has a separate cooperative 5-second inspection budget; the 2-second composition/search budget is unchanged. Not a hard process or transport timeout. Mutually exclusive with composition."}
_v4_properties["search_research_knowledge"]["titles_only"]={
    "type":"boolean","description":"Before rederiving a lemma try true with descriptive words, alternate number spellings, artifact or claim ID. Legacy artifact lookup only. Archives are not certification."}
_v4_properties["search_research_knowledge"].update(view={"type":"string","enum":["legacy","evidence","composition"]},cursor=S,scope={"type":"object"},goal_ref={"type":"object"})
_v4_properties["list_research_directions"]["graph"]={"type":"object"}
_v4_properties["get_finalization_target"]["include_context"]={"type":"boolean"}
V4_TOOLS.append(_read_tool("record_research_plan","Optional advisory plan batch: goal_revision, route_revision, link, note, choose_trial. Not proof evidence or authority.",{"problem_id":S,"idempotency_key":{"type":"string","minLength":1,"maxLength":128},"changes":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"object"}},"worker_handle":S},["problem_id","idempotency_key","changes","worker_handle"]))
V4_TOOLS[-1]["inputSchema"]["additionalProperties"]=False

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
    tools=tool_catalog(migrated)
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

def tool_catalog(migrated=False):
    result=copy.deepcopy(V4_TOOLS if migrated else TOOLS)
    if worker_identity.requires_invite():
        next(t for t in result if t["name"]=="join_research")["inputSchema"]["required"]=["invite_code"]
    if team.enabled() or os.environ.get("MATH_HUB_REQUIRE_WORKER")=="1":
        for tool in result:
            if tool["name"] in (WRITES | IDENTITY_READS):
                required=tool["inputSchema"].setdefault("required",[])
                if "worker_handle" not in required: required.append("worker_handle")
    return result


def dispatch_tool(svc: ResearchHubService, name: str, args: dict[str, Any], *, actor_id: str, auth_token: str, session_id: str) -> Any:
    handle = args.get("existing_worker_handle") if name == "join_research" else args.get("worker_handle")
    if handle is not None:
        # Verify before creating a lock file; verify again under the fence.
        with svc.db.read_tx() as conn:
            worker_identity.validate_family(svc, actor_id, auth_token, conn=conn)
            worker, _ = worker_identity._identity(handle, actor_id)
            worker_identity.validate_worker(svc, worker, handle, conn=conn)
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
            return _dispatch_tool(svc, name, args, actor_id=actor_id, auth_token=auth_token, session_id=session_id)
    return _dispatch_tool(svc, name, args, actor_id=actor_id, auth_token=auth_token, session_id=session_id)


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
    scoped = "wk_" + hashlib.sha256((worker + "\0" + raw_key).encode()).hexdigest()
    with svc.db.read_tx() as conn:
        row = conn.execute(
            "SELECT operation,response_json,created_at FROM idempotency_keys "
            "WHERE actor_id=? AND idempotency_key=? AND operation IN ('commit_result','propose_claim')",
            (worker, scoped)).fetchone()
    if row is None:
        return {"status":"UNKNOWN", "instruction":"No matching receipt visible. Keep the draft and key. Do not infer termination or retry."}
    result = json.loads(row["response_json"])["result"]
    fields = ("artifact_id", "problem_id", "claim_id", "version", "claim_version", "content_hash")
    return {"status":"COMMITTED", "operation":row["operation"], "created_at":row["created_at"],
            "result":{k:result[k] for k in fields if k in result}}


def _dispatch_tool(svc: ResearchHubService, name: str, args: dict[str, Any], *, actor_id: str, auth_token: str, session_id: str, resolved_worker=None) -> Any:
    actor = worker_identity.validate_family(svc, actor_id, auth_token)
    if actor["role"] != "AI":
        raise PermissionBoundaryError("Only authenticated AI clients may use this interface.")
    args = dict(args)
    migrated=_mode(svc)
    catalog=V4_TOOLS if migrated else TOOLS
    version=V4_VERSION if migrated else HUB_VERSION
    if name == "join_research":
        if set(args) - {"label","invite_code","existing_worker_handle"}:
            raise PermissionBoundaryError("Invalid enrollment arguments")
        return worker_identity.join(svc, actor_id, args.get("label", ""), transport=session_id,invite_code=args.get("invite_code"),existing_worker_handle=args.get("existing_worker_handle"))
    handle = args.pop("worker_handle", None)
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
            args["idempotency_key"] = "wk_" + hashlib.sha256((actor_id + "\0" + key).encode()).hexdigest()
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
                result["dependency_check"]={"status":"VALID_AT_READ","pinned":pins,
                                            "node_count":1+len(deps),"max_depth":MAX_DEPENDENCY_DEPTH,**stats}
        if handle is None:
            result["auth_status"]="WORKER_HANDLE_MISSING"
            result["recovery_instruction"]="This is transport identity, not an existing researcher. For an existing researcher, stop and restore the private worker_handle from the local operator; do not join again. Verify worker_id exactly after restoration."
        return result
    # Reject spoofing rather than accepting caller-provided provenance.
    for key in ("actor_id", "reviewer_actor_id"):
        if key in args and args[key] != actor_id:
            raise PermissionBoundaryError("Caller cannot select another actor")
        args.pop(key, None)
    if "session_id" in args and args["session_id"] != session_id:
        raise PermissionBoundaryError("Caller cannot select another session")
    args.pop("session_id", None)
    schema=next((t["inputSchema"] for t in catalog if t["name"]==name),None)
    if schema is None: raise KeyError("Unknown or unavailable tool")
    if set(args)-set(schema["properties"]):
        raise TypeError("Unexpected tool arguments: "+", ".join(sorted(set(args)-set(schema["properties"]))))
    if name in WRITES:
        args["reviewer_actor_id" if name == "record_review" else "actor_id"] = actor_id
        args["session_id"] = session_id
    if name in IDENTITY_READS:
        args["actor_id"]=actor_id
    if name == "record_review" and args.get("expected_claim_version") is None:
        raise ValueError("expected_claim_version is required")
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
    result=mapping[name](args)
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


def _send(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def run_stdio_server() -> None:
    # MCP is UTF-8 even when the Windows console code page is not.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    db = HubDatabase(default_db_path())
    svc = ResearchHubService(db)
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
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_catalog(migrated)}})
            elif method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments") or {}
                try:
                    from .tx_observe import trace_dispatch
                    with trace_dispatch(params.get("_meta"), tool_name, svc.db.db_path):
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
                                            {"error": type(exc).__name__, "message": str(exc), **({"code": exc.reason_code} if getattr(exc, "reason_code", None) else {})},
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
