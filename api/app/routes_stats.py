"""Stats, health, config, and RBAC config endpoints.

RBAC gate is handled by middleware for /api/stats.
Public endpoints (/api/config/agents, /api/rbac/config, /api/health) are in PUBLIC_PATHS.
"""

import os
import json
from fastapi import APIRouter, Request, Query
from typing import Optional
from database import get_db
from models import StatsResponse
from rbac import get_rbac_config

router = APIRouter(prefix="/api", tags=["Stats"])

_AGENT_TABS = json.loads(os.getenv("AGENT_TABS", "[]"))


@router.get("/stats", summary="Dashboard statistics", response_model=StatsResponse)
async def stats(request: Request, agent: Optional[str] = Query(None, description="Filter by agent name")):
    with get_db() as db:
        agent_clause = " WHERE agent = ?" if agent else ""
        agent_params = [agent] if agent else []
        r = db.execute(f"""SELECT
            COUNT(*) as total,
            SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) as open,
            SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END) as resolved,
            SUM(CASE WHEN source='from-memory' THEN 1 ELSE 0 END) as from_memory
            FROM processed_alerts{agent_clause}""", agent_params).fetchone()
        rb_clause = " WHERE agent = ?" if agent else ""
        rb = db.execute(f"""SELECT
            COUNT(*) as total,
            SUM(CASE WHEN source='llm' THEN 1 ELSE 0 END) as llm,
            SUM(CASE WHEN source='manual' THEN 1 ELSE 0 END) as manual,
            COALESCE(SUM(resolved_count),0) as total_resolved
            FROM runbooks{rb_clause}""", agent_params).fetchone()
        return StatsResponse(
            total=r["total"], open=r["open"], resolved=r["resolved"],
            from_memory=r["from_memory"], runbooks=rb["total"],
            rb_llm=rb["llm"], rb_manual=rb["manual"], rb_total_resolved=rb["total_resolved"],
        )


@router.get("/config/agents", summary="Configured agent tabs",
             description="Returns agent tabs defined in Helm values. Public endpoint.")
async def config_agents():
    return {"agents": _AGENT_TABS}


@router.get("/rbac/config", summary="RBAC config for frontend",
             description="Returns role definitions and permission model. Public endpoint for UI rendering.")
async def rbac_config_endpoint():
    cfg = get_rbac_config()
    return {
        "version": cfg.get("version"),
        "role_hierarchy": cfg.get("role_hierarchy"),
        "roles": {
            name: {
                "display_name": r.get("display_name"),
                "scope": r.get("scope"),
                "description": r.get("description"),
                "badge_color": r.get("badge_color"),
            }
            for name, r in cfg.get("roles", {}).items()
        },
        "defaults": cfg.get("defaults", {}),
    }


@router.get("/health", summary="Health check")
async def health():
    return {"status": "healthy"}


@router.get("/fingerprints", summary="List fingerprints")
async def get_fingerprints():
    with get_db() as db:
        rows = db.execute("SELECT * FROM fingerprints").fetchall()
        return {r["fingerprint"]: r["alertname"] for r in rows}


@router.post("/fingerprints", summary="Save fingerprint map",
              description="Poller stores the alert fingerprint mapping.")
async def save_fingerprints(body: dict):
    with get_db() as db:
        db.execute("DELETE FROM fingerprints")
        for fp, name in body.items():
            db.execute("INSERT INTO fingerprints VALUES (?,?)", (fp, name))
        return {"status": "saved", "count": len(body)}
