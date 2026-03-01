"""Runbook CRUD endpoints.

RBAC gate is handled by middleware. Agent-scope write checks done inline.
"""

from fastapi import APIRouter, Request, HTTPException, Query
from typing import Optional
from database import get_db
from models import RunbookSave, RunbookUpdate
from rbac import (
    get_user_roles_from_request, visible_agents,
    check_permission, rbac_error,
)

router = APIRouter(prefix="/api", tags=["Runbooks"])


@router.get("/runbooks", summary="List all runbooks")
async def list_runbooks(
    request: Request,
    agent: Optional[str] = Query(None, description="Filter by agent name"),
):
    user_roles = get_user_roles_from_request(request)
    with get_db() as db:
        if agent:
            rows = db.execute("SELECT * FROM runbooks WHERE agent=? ORDER BY updated_at DESC", (agent,)).fetchall()
        else:
            all_agents_rows = db.execute(
                "SELECT DISTINCT agent FROM runbooks WHERE agent IS NOT NULL AND agent != ''"
            ).fetchall()
            all_agents = [r["agent"] for r in all_agents_rows]
            vis = visible_agents(user_roles, all_agents)
            if set(vis) >= set(all_agents):
                rows = db.execute("SELECT * FROM runbooks ORDER BY updated_at DESC").fetchall()
            elif vis:
                placeholders = ",".join("?" for _ in vis)
                rows = db.execute(
                    f"SELECT * FROM runbooks WHERE agent IN ({placeholders}) ORDER BY updated_at DESC", vis
                ).fetchall()
            else:
                rows = []
        return {"count": len(rows), "runbooks": [dict(r) for r in rows]}


@router.get("/runbook/{alertname}", summary="Get runbook by alert name")
async def get_runbook(alertname: str):
    with get_db() as db:
        row = db.execute("SELECT * FROM runbooks WHERE alertname=?", (alertname,)).fetchone()
        if not row:
            raise HTTPException(404, "Runbook not found")
        return dict(row)


@router.post("/runbook/{alertname}", summary="Save or update runbook",
              description="Poller and resolve flow use this to persist runbook templates.")
async def save_runbook(alertname: str, body: RunbookSave):
    if not body.template:
        raise HTTPException(400, "template required")
    with get_db() as db:
        existing = db.execute("SELECT resolved_count FROM runbooks WHERE alertname=?", (alertname,)).fetchone()
        if existing:
            db.execute(
                "UPDATE runbooks SET template=?, source=?, agent=?, resolved_count=resolved_count+1, updated_at=CURRENT_TIMESTAMP WHERE alertname=?",
                (body.template, body.source, body.agent, alertname),
            )
            return {"status": "updated", "resolved_count": existing["resolved_count"] + 1}
        else:
            db.execute(
                "INSERT INTO runbooks (alertname, template, resolved_count, source, agent) VALUES (?,?,1,?,?)",
                (alertname, body.template, body.source, body.agent),
            )
            return {"status": "created", "resolved_count": 1}


@router.patch("/runbook/{alertname}", summary="Edit runbook template",
               description="Writers can manually edit runbook templates.")
async def update_runbook(request: Request, alertname: str, body: RunbookUpdate):
    with get_db() as db:
        existing = db.execute("SELECT * FROM runbooks WHERE alertname=?", (alertname,)).fetchone()
        if not existing:
            raise HTTPException(404, "Runbook not found")

        user_roles = get_user_roles_from_request(request)
        runbook_agent = existing["agent"] if existing["agent"] else None
        if runbook_agent and not check_permission(user_roles, "runbooks.write", runbook_agent):
            return rbac_error(
                "AGENT_ACCESS_DENIED", 403,
                f"You don't have write permission for agent '{runbook_agent}' runbooks.",
                detail={"agent": runbook_agent, "your_roles": user_roles},
                hint=f"You need 'writer' or 'admin' role for agent '{runbook_agent}'.",
            )

        updates, params = [], []
        if body.template is not None:
            updates.append("template=?")
            params.append(body.template)
            updates.append("source='manual'")
        if body.auto_execute is not None:
            updates.append("auto_execute=?")
            params.append(body.auto_execute)
        if updates:
            updates.append("updated_at=CURRENT_TIMESTAMP")
            params.append(alertname)
            db.execute(
                f"UPDATE runbooks SET {', '.join(updates)} WHERE alertname=?", params,
            )
        return {"status": "updated", "alertname": alertname}
