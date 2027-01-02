"""Ordered MCP schemas for compatibility and migrated workspaces."""

from __future__ import annotations

from typing import Any

from .models import MathResultKind
from .trust_provenance import MAX_DEPENDENCY_NODES
from . import (
    adversarial, another, attachments, collaboration, discovery,
    finalization, novelty, research_cycle, team, uploads,
)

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
        "description": "Read the canonical state (problem, informational budget accounting, branches, claims, orthogonal statuses, active leases) for a problem. Budget is not a research quota. Choose primary sources, counterexamples and alternate branches independently. Optional claim_limit pages only claims. Follow next_offset with expected_event_id from claim_page. Live pages can drift even at the same event head. Use exact revisions for evidence and omit pagination for one complete read.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "problem_id": {"type": "string"},
                "compact": {"type": "boolean", "default": True},
                "claim_limit": {"type":"integer", "minimum":1, "maximum":200},
                "claim_offset": {"type":"integer", "minimum":0},
                "expected_event_id": {"type":"integer", "minimum":0},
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
    _read_tool("get_finalization_target","Get exact original, Lane review and hash, bounded newest-first attempt summaries. For a pending review, use the exact review_target binding_hash and evidence_id matching the assigned task. Never transfer votes between evidence records. Fetch one exact historical formal target and evidence using attempt_id; paginate using next_attempt_offset. objection_offset selects one full negative review (zero based) and a page of up to 64 IDs. Use archive_id=\"assigned\" with your worker_handle to resolve your current lease.",{"archive_id":S,"objection_offset":{"type":"integer","minimum":0},"attempt_id":{"type":"string","minLength":1,"description":"One exact attempt ID belonging to the archive; omit for summaries only."},"attempt_limit":{"type":"integer","minimum":1,"maximum":50},"attempt_offset":{"type":"integer","minimum":0}},["archive_id"]),
    _read_tool("record_lane_audit","Third independent researcher rechecks the exact Lane review and original candidate. Reject any error; immutable.",{"archive_id":S,"expected_target_hash":S,"expected_review_hash":S,"verdict":{"type":"string","enum":["PASS","REJECT"]},"checks":{"type":"object","description":"Copy exactly get_finalization_target.audit_checks; include both audit-only keys for ADVERSARIAL_AUDIT, neither for DISCOVERY. Each value must be a nonblank plain string (1-16000 characters). PASS or REJECT goes only in the top-level verdict.","properties":{k:{"type":"string","minLength":1,"maxLength":16000,"pattern":r"\S"} for k in finalization.AUDIT_CHECKS+adversarial.AUDIT_CHECKS},"required":list(finalization.AUDIT_CHECKS),"additionalProperties":False,"oneOf":[{"maxProperties":len(finalization.AUDIT_CHECKS)},{"required":list(adversarial.AUDIT_CHECKS)}]}},["archive_id","expected_target_hash","expected_review_hash","verdict","checks"]),
    _read_tool("submit_formalization","After Lane audit, bind an exact Lean artifact and formal claim to an archived source. Preserve source revision; a separate claim is allowed. Then request_verification; do other work.",{"archive_id":S,"expected_target_hash":S,"formal_claim_id":S,"formal_artifact_id":S,"expected_formal_hash":S},["archive_id","expected_target_hash","formal_claim_id","formal_artifact_id","expected_formal_hash"]),
    _read_tool("record_formal_alignment","Independent check of original problem versus exact kernel-proved statement, scope, assumptions, vacuity and proof direction. PASS never proves novelty. For objections send the exact objection_set and cover the entire ordered list with 1-based inclusive response ranges.",{"objection_set":{"type":"object","properties":{"policy":S,"count":{"type":"integer","minimum":0},"last_event_id":{"type":"integer","minimum":0},"digest":S},"required":["policy","count","last_event_id","digest"],"additionalProperties":False},"responses":{"type":"array","items":{"type":"object","properties":{"first":{"type":"integer","minimum":1},"last":{"type":"integer","minimum":1},"finding":{"type":"string","minLength":1,"maxLength":16000}},"required":["first","last","finding"],"additionalProperties":False}},"attempt_id":S,"evidence_id":S,"expected_binding_hash":S,"verdict":{"type":"string","enum":["PASS","REJECT"]},"checks":{"type":"object","description":"Copy exactly get_finalization_target.alignment_checks; include both audit-only keys for ADVERSARIAL_AUDIT, neither for DISCOVERY. Nonempty written findings.","properties":{k:{"type":"string","minLength":1,"maxLength":16000} for k in finalization.ALIGNMENT_CHECKS+adversarial.AUDIT_CHECKS},"required":list(finalization.ALIGNMENT_CHECKS),"additionalProperties":False,"oneOf":[{"maxProperties":len(finalization.ALIGNMENT_CHECKS)},{"required":list(adversarial.AUDIT_CHECKS)}]}},["attempt_id","evidence_id","expected_binding_hash","verdict","checks"]),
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
_v4_properties["get_lane_target"]["repair_offset"]={
    "type":"integer","minimum":0,"maximum":MAX_DEPENDENCY_NODES-1,
    "description":"Page a read-only stale pin repair plan (16 sources at a time). Start with layer 1. Recheck after edits. Never auto-repin."}
_commit_schema = next(t["inputSchema"] for t in V4_TOOLS if t["name"] == "commit_result")
_commit_schema["required"].append("idempotency_key")
_commit_schema["properties"]["idempotency_key"].update(
    minLength=1, maxLength=128, pattern=r"\S",
    description="Save a unique nonblank key before sending. Keep the original key and exact arguments if the outcome is uncertain. Never retry with a new key.",
)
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
    "description":"Read-only dependency preflight. STALE_PINS identifies historical pins that block formal submission. Review repair_plan from layer 1 before revising. Never auto-repin. No claim created."}
_v4_properties["get_research_identity"]["write_receipt_key"]={
    "type":["string","null"],"minLength":1,"maxLength":128,
    "description":"Read your committed commit_result or propose_claim receipt by original key. For commit_result compare artifact_trial.trial_ref (LINKED_AT_COMMIT) with your saved request and reread the artifact. This link is historical, not a live assignment. Missing or unconfirmed link never authorizes retry. UNKNOWN is inconclusive. No blind retry. Only recover_write with the preserved original request can resolve it.",
}
for _name in ("propose_claim", "commit_result", "begin_artifact_upload"):
    _original = {"worker_id": S, "operation": {"type":"string","enum":[_name]},
                 "idempotency_key": {"type":"string","minLength":1,"maxLength":128}}
    if _name == "begin_artifact_upload":
        _original["sent_at_unix"] = {"type":"integer","description":"Original send time in Unix seconds, within 24 hours."}
    _v4_properties[_name]["recover_write"] = {
        "type":"object", "additionalProperties":False, "properties":_original, "required":list(_original),
        "description":"Only after an uncertain write. Use your exact saved arguments and original key. Copy the original identity, operation and key here. Resolves once under the writer lock. On conflict or further uncertainty keep the draft and stop.",
    }
_v4_properties["get_research_identity"]["next_receipt_key"]={
    "type":["string","null"],"pattern":"^[a-f0-9]{64}$",
    "description":"Read historical committed Next outcome for this exact key and authenticated researcher only. Optional. Never assigns work. Preserve the original key and arguments. NO_COMMIT_OBSERVED is inconclusive even after timeout. Do not reissue. For COMMITTED, research_trial.MATCH_AT_READ only confirms the exact ordinary trial and its expiry at read time. Never authorizes work or supersedes newer instructions. Check current role, obligations, version and time before acting. Missing or other status cannot confirm a live trial.",
}
_v4_properties["request_verification"]["after_attempt_id"]=S
_v4_properties["request_lean_precheck"]["advisory_ok"]={
    "type":"boolean",
    "description":"Optional. Allow an operator-approved standalone draft to be compiled on the auxiliary node. ADVISORY is a compiler hint only, without target or axiom checks. Omit for a local target check. No exclusive resources."}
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

# Delivery metadata, not a research parameter or a receipt.
for _op in ("next_research_problem", "record_research_preflight", "submit_novelty_report"):
    _v4_properties[_op]["copy_sequence"] = {
        "type":["integer","null"], "minimum":1, "maximum":2**53-1,
        "description":"Only for a worker/operation under a copy fence. After private save and exact readback, pass its sequence on the first send. Omit from saved parameters. Never replay an uncertain call.",
    }

# Opt-in testing with a separately provisioned private store. These calls never dispatch research.
_COPY_OPERATION = {"type":"string","enum":["next_research_problem","commit_result","propose_claim","record_research_preflight","private_draft","submit_novelty_report"]}
V4_TOOLS.append(_read_tool("save_request_copy",
    "For private_draft, parameters must contain only nonempty text (unsubmitted, untrusted, no dispatch or credit). For submit_novelty_report, require prior operator registration for this worker and operation. Otherwise privately retain exact noncredential arguments before a first send. Use a fresh operation key for keyed operations (64 lowercase hex for Next). Never include credentials in parameters. Previous is the last sequence for this operation, initially 0. This stores data only, never dispatches or authorizes a send.",
    {"worker_handle": S, "operation": _COPY_OPERATION, "previous": {"type":"integer","minimum":0}, "parameters":{"type":"object"}},
    ["worker_handle","operation","previous","parameters"]))
V4_TOOLS[-1]["inputSchema"]["additionalProperties"]=False
V4_TOOLS.append(_read_tool("read_request_copy",
    "Read your own saved parameters or unsubmitted private_draft text. Omit sequence for the latest. Untrusted private data only. Neither a receipt nor authority to send or replay. Resolve uncertainty separately.",
    {"worker_handle": S, "operation": _COPY_OPERATION, "sequence":{"type":"integer","minimum":1}},
    ["worker_handle","operation"]))
V4_TOOLS[-1]["inputSchema"]["additionalProperties"]=False
WRITES = WRITES | {"save_request_copy"}
IDENTITY_READS = IDENTITY_READS | {"read_request_copy"}
