"""Alert CRUD endpoints.

RBAC enforcement is handled centrally by the middleware via route_permissions.py.
Agent-scope filtering for read queries uses rbac helpers directly.
"""

import time
from fastapi import APIRouter, Request, Query, HTTPException
from typing import Optional
from database import get_db
from models import AlertCreate, AlertUpdate, ResolveRequest
from rbac import (
    get_user_roles_from_request, visible_agents,
    get_agent_filter_clause, check_permission, rbac_error,
)

router = APIRouter(prefix="/api", tags=["Alerts"])


def _get_all_agents():
    with get_db() as db:
        rows = db.execute(
            "SELECT DISTINCT agent FROM processed_alerts WHERE agent IS NOT NULL AND agent != ''"
        ).fetchall()
        return [r["agent"] for r in rows]


@router.get("/runs", summary="List alert runs",
             description="Returns alert runs grouped by minute within a time window.")
async def get_runs(
    request: Request,
    hours: int = Query(8, description="Hours to look back"),
    start: Optional[str] = Query(None, description="Start time (UTC)"),
    end: Optional[str] = Query(None, description="End time (UTC)"),
    agent: Optional[str] = Query(None, description="Filter by agent name"),
):
    user_roles = get_user_roles_from_request(request)
    all_agents = _get_all_agents()

    with get_db() as db:
        clauses, params = [], []
        if start and end:
            clauses += ["created_at >= ?", "created_at <= ?"]
            params += [start, end]
        else:
            cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - hours * 3600))
            clauses.append("created_at >= ?")
            params.append(cutoff)
        if agent:
            clauses.append("agent = ?")
            params.append(agent)
        else:
            agent_clause, agent_params = get_agent_filter_clause(user_roles, all_agents)
            if agent_clause:
                clauses.append(agent_clause.lstrip("AND "))
                params.extend(agent_params)

        where = " AND ".join(clauses) if clauses else "1=1"
        rows = db.execute(f"""
            SELECT substr(created_at, 1, 16) as run_key, COUNT(*) as total,
                SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) as critical,
                SUM(CASE WHEN severity='warning' THEN 1 ELSE 0 END) as warning,
                SUM(CASE WHEN status='open' THEN 1 ELSE 0 END) as open_count,
                SUM(CASE WHEN status='resolved' THEN 1 ELSE 0 END) as resolved_count
            FROM processed_alerts WHERE {where}
            GROUP BY run_key ORDER BY run_key DESC
        """, params).fetchall()
        return {"runs": [dict(r) for r in rows]}


@router.get("/alerts", summary="List alerts",
             description="Retrieve alerts filtered by run key, status, agent, or time range.")
async def get_alerts(
    request: Request,
    run: Optional[str] = Query(None, description="Run key (minute prefix)"),
    status: Optional[str] = Query(None),
    agent: Optional[str] = Query(None, description="Filter by agent name"),
    limit: int = Query(500),
    hours: int = Query(24),
    start: Optional[str] = Query(None),
    end: Optional[str] = Query(None),
):
    user_roles = get_user_roles_from_request(request)
    all_agents = _get_all_agents()

    with get_db() as db:
        clauses, params = [], []
        if run:
            clauses.append("substr(created_at, 1, 16) = ?")
            params.append(run)
        elif start and end:
            clauses += ["created_at >= ?", "created_at <= ?"]
            params += [start, end]
        else:
            cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - hours * 3600))
            clauses.append("created_at >= ?")
            params.append(cutoff)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if agent:
            clauses.append("agent = ?")
            params.append(agent)
        else:
            agent_clause, agent_params = get_agent_filter_clause(user_roles, all_agents)
            if agent_clause:
                clauses.append(agent_clause.lstrip("AND "))
                params.extend(agent_params)

        where = " AND ".join(clauses) if clauses else "1=1"
        params.append(limit)
        rows = db.execute(
            f"SELECT * FROM processed_alerts WHERE {where} ORDER BY created_at DESC LIMIT ?", params
        ).fetchall()
        return {"count": len(rows), "alerts": [dict(r) for r in rows]}


@router.get("/alerts/{alert_id}", summary="Get alert by ID")
async def get_alert_detail(request: Request, alert_id: int):
    user_roles = get_user_roles_from_request(request)
    with get_db() as db:
        row = db.execute("SELECT * FROM processed_alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Alert not found")
        all_agents = _get_all_agents()
        vis = visible_agents(user_roles, all_agents)
        if row["agent"] and row["agent"] not in vis:
            raise HTTPException(404, "Alert not found")
        return dict(row)


@router.post("/alerts", summary="Ingest alert",
              description="Poller pushes processed alerts through this endpoint.")
async def create_alert(body: AlertCreate):
    with get_db() as db:
        db.execute(
            """INSERT INTO processed_alerts
            (fingerprint,alertname,namespace,pod,severity,description,resolution,source,agent,cluster,team)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (body.fingerprint, body.alertname, body.namespace, body.pod, body.severity,
             body.description, body.resolution, body.source, body.agent, body.cluster, body.team),
        )
        aid = db.execute("SELECT last_insert_rowid()").fetchone()[0]

        auto_promo = _check_auto_execute(db, aid, body.alertname, body.cluster, body.agent)

        return {"status": "created", "id": aid, "auto_promotions": auto_promo}


def _check_auto_execute(db, alert_id: int, alertname: str, cluster: str, agent: str) -> list:
    """If runbook.auto_execute=1 AND matching environment.approval_mode='auto-execute', create promotion."""
    if not cluster or not agent:
        return []

    runbook = db.execute(
        "SELECT auto_execute FROM runbooks WHERE alertname=?", (alertname,)
    ).fetchone()
    if not runbook:
        return []

    auto_exec_col = runbook["auto_execute"] if "auto_execute" in runbook.keys() else 0
    if not auto_exec_col:
        return []

    env = db.execute(
        "SELECT * FROM environments WHERE name=? AND agent_name=? AND approval_mode='auto-execute'",
        (cluster, agent),
    ).fetchone()
    if not env:
        return []

    now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    db.execute(
        """INSERT INTO promotions
           (alert_id, environment_id, initiated_by, status, started_at, created_at)
           VALUES (?,?,NULL,'running',?,?)""",
        (alert_id, env["id"], now, now),
    )
    promo_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]

    return [{
        "promotion_id": promo_id,
        "environment": env["name"],
        "environment_display_name": env["display_name"],
        "mcp_server_url": env["mcp_server_url"] if "mcp_server_url" in env.keys() else "",
        "status": "running",
    }]


@router.patch("/alerts/{alert_id}", summary="Update alert fields")
async def update_alert(request: Request, alert_id: int, body: AlertUpdate):
    with get_db() as db:
        row = db.execute("SELECT * FROM processed_alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Alert not found")

        user_roles = get_user_roles_from_request(request)
        if row["agent"] and not check_permission(user_roles, "alerts.write", row["agent"]):
            return rbac_error(
                "AGENT_ACCESS_DENIED", 403,
                f"You don't have write permission for agent '{row['agent']}'.",
                detail={"agent": row["agent"], "your_roles": user_roles},
                hint=f"You need 'writer' or 'admin' role for agent '{row['agent']}'.",
            )

        if body.touch:
            now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
            db.execute("UPDATE processed_alerts SET created_at=? WHERE id=?", (now, alert_id))
            return {"status": "touched", "id": alert_id}
        if body.resolution is not None:
            db.execute("UPDATE processed_alerts SET resolution=? WHERE id=?", (body.resolution, alert_id))
        if body.status is not None:
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) if body.status == "resolved" else None
            db.execute("UPDATE processed_alerts SET status=?, resolved_at=? WHERE id=?", (body.status, ts, alert_id))
        return {"status": "updated", "id": alert_id}


@router.post("/alerts/{alert_id}/resolve", summary="Resolve alert + auto-create runbook",
              description="Marks the alert resolved, templatizes the resolution as a runbook, and propagates to siblings.")
async def resolve_alert(request: Request, alert_id: int, body: ResolveRequest):
    with get_db() as db:
        row = db.execute("SELECT * FROM processed_alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Alert not found")

        user_roles = get_user_roles_from_request(request)
        if row["agent"] and not check_permission(user_roles, "alerts.resolve", row["agent"]):
            return rbac_error(
                "AGENT_ACCESS_DENIED", 403,
                f"You don't have resolve permission for agent '{row['agent']}'.",
                detail={"agent": row["agent"], "your_roles": user_roles},
                hint=f"You need 'writer' or 'admin' role for agent '{row['agent']}'.",
            )

        alertname = row["alertname"]
        resolution = body.resolution or row["resolution"]

        template = resolution
        ns_val = row["namespace"] or ""
        pod_val = row["pod"] or ""
        if pod_val and len(pod_val) > 2:
            template = template.replace(pod_val, "{pod}")
        if ns_val and len(ns_val) > 1 and ns_val != "-":
            template = template.replace(ns_val, "{namespace}")

        existing = db.execute("SELECT resolved_count FROM runbooks WHERE alertname=?", (alertname,)).fetchone()
        if existing:
            db.execute(
                "UPDATE runbooks SET template=?, resolved_count=resolved_count+1, updated_at=CURRENT_TIMESTAMP WHERE alertname=?",
                (template, alertname),
            )
            count = existing["resolved_count"] + 1
        else:
            db.execute("INSERT INTO runbooks (alertname, template, resolved_count) VALUES (?,?,1)", (alertname, template))
            count = 1

        db.execute(
            "UPDATE processed_alerts SET status='resolved', resolved_at=CURRENT_TIMESTAMP, resolution=? WHERE id=?",
            (resolution, alert_id),
        )

        siblings = db.execute(
            "SELECT id, namespace, pod FROM processed_alerts WHERE alertname=? AND status='open' AND id!=?",
            (alertname, alert_id),
        ).fetchall()
        updated_siblings = 0
        for sib in siblings:
            adapted = template
            if sib["namespace"]:
                adapted = adapted.replace("{namespace}", sib["namespace"])
            if sib["pod"]:
                adapted = adapted.replace("{pod}", sib["pod"])
            db.execute("UPDATE processed_alerts SET resolution=?, source='from-memory' WHERE id=?", (adapted, sib["id"]))
            updated_siblings += 1

        return {
            "status": "resolved",
            "alertname": alertname,
            "resolved_count": count,
            "siblings_updated": updated_siblings,
        }
