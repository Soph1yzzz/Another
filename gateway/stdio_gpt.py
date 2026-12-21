"""Start an authenticated research-only MCP process without a shell bridge."""
import os
from pathlib import Path
import sys

if len(sys.argv) not in (2, 3) or sys.argv[1] not in {"gpt", "neon"}:
    raise SystemExit("Specify gpt or neon and optionally the explicit research root")
actor = sys.argv[1]
if len(sys.argv) == 3:
    os.environ["MATH_HUB_ROOT"] = sys.argv[2]
if not os.environ.get("MATH_HUB_ROOT"):
    os.environ["MATH_HUB_ROOT"] = str(Path(__file__).resolve().parents[1] / "core")
root = Path(os.environ["MATH_HUB_ROOT"]).resolve()
os.environ.pop("CONTROL_PLANE_API_KEY", None)
os.environ["MATH_HUB_REQUIRE_WORKER"] = "1"
if os.name == "nt":
    os.environ.setdefault("MATH_HUB_WORKER_VAULT_REQUIRED", "1")
os.environ["MATH_HUB_TEAM_MODE"] = "1"
os.environ["MATH_HUB_REQUIRE_NOVELTY"] = "1"
os.environ["MATH_HUB_REQUIRE_DISCOVERY_SURVEY"] = "1"
os.environ["MATH_HUB_DB"] = str(root / "data" / "research_hub.db")
os.environ["MATH_HUB_ACTOR_ID"] = actor
os.environ["MATH_HUB_AUTH_TOKEN"] = (root / "data" / "client_credentials" / f"{actor}.token").read_text(encoding="utf-8-sig").strip()
os.environ["MATH_HUB_VERIFIER_SECRET"] = (root / "data" / ".verifier_secret").read_text(encoding="utf-8").strip()
if not os.environ["MATH_HUB_VERIFIER_SECRET"]:
    raise SystemExit("Missing verifier secret")
sys.path.insert(0, str(root / "src"))
# GPT connector response compatibility: preserve artifact text under a non-envelope key.
# Only the GPT tunnel invokes this launcher; shared stdio and Neon stay unchanged.
if actor != "gpt":
    raise SystemExit("GPT-only transport adapter")
from math_hub import mcp_server
_original_dispatch = mcp_server.dispatch_tool

def _dispatch(*args, **kwargs):
    result = _original_dispatch(*args, **kwargs)
    name = args[1]
    if name == "read_artifact" and isinstance(result, dict) and isinstance(result.get("content"), str):
        result = dict(result)
        result["artifact_content"] = result.pop("content")
        result["content_field"] = "artifact_content"
    return result

mcp_server.dispatch_tool = _dispatch
mcp_server.run_stdio_server()
