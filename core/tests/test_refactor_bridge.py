"""Synthetic schema and MCP boundary regressions."""

import os
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from math_hub import db, db_schema, mcp_catalog
from math_hub import mcp_server as server


LEGACY_NAMES = """
list_problems register_problem read_state read_changes create_branch propose_claim
update_claim compare_branches reserve_work commit_result list_incomplete_work
request_verification read_verification record_review add_literature propose_skill_change
activate_skill_version rollback_skill list_artifacts read_artifact list_skills
read_skill read_claim_revision join_research get_research_identity get_lane_target
record_lane_review request_lane_review list_lane_queue read_literature_text
archive_research list_research_archive read_research_archive next_research_problem
record_research_preflight submit_novelty_report review_novelty get_novelty_status
send_research_message list_research_messages acknowledge_research_message
read_lane_review read_artifact_attachment get_hub_capabilities get_research_portfolio
record_discovery_survey get_research_vote cast_research_vote reopen_research
propose_research_direction evolve_research_problem list_research_directions
search_research_knowledge record_strategy_outcome get_verification_profile
get_research_health propose_harness_improvement record_literature_fact
search_literature_catalog list_finalization_queue get_finalization_target
record_lane_audit submit_formalization record_formal_alignment get_team_state
list_topic_proposals submit_topic_proposal cast_topic_vote request_team_review
send_team_message list_team_messages acknowledge_team_message get_audit_target
submit_audit_finding record_audit_dependency list_audit_findings
list_deferred_revalidation begin_artifact_upload append_artifact_chunk
read_artifact_upload seal_artifact_upload request_lean_precheck read_lean_precheck
""".split()


class BridgeRefactorTests(unittest.TestCase):
    def test_schema_failure_rolls_back_and_closes(self):
        self.assertIs(db.SCHEMA_SQL, db_schema.SCHEMA_SQL)
        conn = Mock()
        seen = []

        def execute(sql):
            seen.append(sql)
            if sql == "PRAGMA table_info(research_rounds)":
                raise sqlite3.OperationalError("synthetic migration failure")

        conn.execute.side_effect = execute
        fixture = SimpleNamespace(_connect=lambda: conn)
        with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic migration"):
            db.HubDatabase._init_schema(fixture)
        conn.executescript.assert_called_once()
        self.assertTrue(conn.executescript.call_args.args[0].startswith(db.SCHEMA_SQL))
        self.assertEqual(seen, [
            "PRAGMA foreign_keys=OFF", "BEGIN IMMEDIATE",
            "PRAGMA table_info(research_rounds)", "ROLLBACK",
        ])
        conn.close.assert_called_once_with()

    def test_catalog_order_and_per_request_isolation(self):
        self.assertIs(server.TOOLS, mcp_catalog.TOOLS)
        self.assertIs(server.V4_TOOLS, mcp_catalog.V4_TOOLS)
        with (
            patch.object(server.team, "enabled", return_value=False),
            patch.object(server.worker_identity, "requires_invite", return_value=True),
            patch.dict(os.environ, {"MATH_HUB_REQUIRE_WORKER": "1"}),
        ):
            for migrated in (False, True):
                tools = server.tool_catalog(migrated)
                expected = LEGACY_NAMES + (["record_research_plan"] if migrated else [])
                self.assertEqual([t["name"] for t in tools], expected)
                schemas = {t["name"]: t["inputSchema"] for t in tools}
                self.assertEqual(schemas["join_research"]["required"], ["invite_code"])
                for name, schema in schemas.items():
                    self.assertIs(schema["additionalProperties"], False)
                    self.assertFalse(
                        {"actor_id", "reviewer_actor_id", "session_id"} & schema["properties"].keys()
                    )
                    if name in server.WRITES | server.IDENTITY_READS:
                        self.assertEqual(schema["required"].count("worker_handle"), 1)
                self.assertEqual(
                    "trial_ref" in schemas["commit_result"]["properties"], migrated
                )
                schemas["commit_result"]["properties"].clear()
                fresh = {t["name"]: t["inputSchema"] for t in server.tool_catalog(migrated)}
                self.assertIn("content", fresh["commit_result"]["properties"])

    def test_dispatch_rejects_spoofing_before_route_lookup(self):
        svc = Mock()
        with (
            patch.object(server.worker_identity, "validate_family", return_value={"role": "AI"}),
            patch.object(server, "_mode", return_value=True),
            patch.object(server, "read_literature_text", return_value={"ok": True}) as read,
        ):
            for family in ("gpt", "neon"):
                auth = dict(actor_id=family, auth_token="synthetic", session_id="fixture")
                with self.assertRaisesRegex(server.PermissionBoundaryError, "another actor"):
                    server.dispatch_tool(svc, "unknown", {"actor_id": "other"}, **auth)
                with self.assertRaisesRegex(TypeError, "Unexpected tool arguments"):
                    server.dispatch_tool(svc, "read_literature_text", {"unexpected": 1}, **auth)
                read.assert_not_called()
                args = {"url": "synthetic", "actor_id": family}
                result = server.dispatch_tool(svc, "read_literature_text", args, **auth)
                self.assertEqual(result, {"ok": True})
                read.assert_called_once_with(url="synthetic")
                self.assertEqual(args["actor_id"], family)
                read.reset_mock()
