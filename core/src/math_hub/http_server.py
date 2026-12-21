"""Optional FastAPI HTTP interface exposing the exact same AI-safe tool surface as MCP."""

from __future__ import annotations

from typing import Any
import hashlib
import os
os.environ.setdefault("MATH_HUB_TEAM_MODE","1")

from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel

from .db import HubDatabase, default_db_path
from .mcp_server import TOOLS, dispatch_tool, HUB_VERSION, tool_catalog
from .models import HubError, PermissionBoundaryError
from .service import ResearchHubService

app = FastAPI(title="AI-Native Skills Math Research Hub", version=HUB_VERSION)
_db = HubDatabase(default_db_path())
_svc = ResearchHubService(_db)


class ToolCallRequest(BaseModel):
    arguments: dict[str, Any] = {}


@app.get("/tools")
def list_tools() -> dict[str, Any]:
    return {"tools": tool_catalog()}


@app.post("/tools/{tool_name}")
def call_tool(tool_name: str, req: ToolCallRequest, authorization: str = Header(default=""), x_actor_id: str = Header(default="")) -> dict[str, Any]:
    try:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise PermissionBoundaryError("Bearer credential required")
        session_id = "http-" + hashlib.sha256((x_actor_id + token).encode()).hexdigest()[:24]
        result = dispatch_tool(_svc, tool_name, req.arguments, actor_id=x_actor_id, auth_token=token, session_id=session_id)
        return {"ok": True, "result": result}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionBoundaryError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except HubError as exc:
        raise HTTPException(status_code=409, detail={"error": type(exc).__name__, "message": str(exc)}) from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
