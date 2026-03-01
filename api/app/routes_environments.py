"""Environment, environment-group, and promotion endpoints.

RBAC gate is handled centrally by middleware via route_permissions.py.
"""

import time
from fastapi import APIRouter, Request, Query, HTTPException
from database import get_db
from models import (
    EnvironmentCreate, EnvironmentUpdate, EnvironmentResponse,
    EnvironmentGroupCreate, EnvironmentGroupUpdate, EnvironmentGroupResponse,
    GroupMembersUpdate, PromoteRequest, PromotionResponse,
)

router = APIRouter(prefix="/api/environments", tags=["Environments"])
promote_router = APIRouter(prefix="/api/alerts", tags=["Promotions"])


def _env_row_to_dict(row) -> dict:
    return {
        "id": row["id"], "name": row["name"], "display_name": row["display_name"],
        "agent_name": row["agent_name"], "kube_context": row["kube_context"] or "",
        "namespace": row["namespace"] or "", "alertmanager_url": row["alertmanager_url"] or "",
        "service_account": row["service_account"] or "",
        "mcp_server_url": row["mcp_server_url"] if "mcp_server_url" in row.keys() else "",
        "approval_mode": row["approval_mode"] or "manual-approve",
        "created_by": row["created_by"], "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


# ── Environments CRUD ──

@router.get("", summary="List environments for an agent")
async def list_environments(agent: str = Query(...)):
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM environments WHERE agent_name=? ORDER BY name", (agent,)
        ).fetchall()
        return [_env_row_to_dict(r) for r in rows]


@router.post("", summary="Create an environment")
async def create_environment(request: Request, body: EnvironmentCreate):
    user = getattr(request.state, "user", None)
    with get_db() as db:
        existing = db.execute("SELECT id FROM environments WHERE name=?", (body.name,)).fetchone()
        if existing:
            raise HTTPException(400, f"Environment '{body.name}' already exists")
        db.execute(
            """INSERT INTO environments
               (name, display_name, agent_name, kube_context, namespace,
                alertmanager_url, service_account, mcp_server_url, approval_mode, created_by)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (body.name, body.display_name, body.agent_name, body.kube_context,
             body.namespace, body.alertmanager_url, body.service_account,
             body.mcp_server_url, body.approval_mode.value,
             user.get("id") if user else None),
        )
        env = db.execute("SELECT * FROM environments WHERE name=?", (body.name,)).fetchone()
        return _env_row_to_dict(env)


@router.patch("/{env_id}", summary="Update an environment")
async def update_environment(env_id: int, body: EnvironmentUpdate):
    with get_db() as db:
        env = db.execute("SELECT * FROM environments WHERE id=?", (env_id,)).fetchone()
        if not env:
            raise HTTPException(404, "Environment not found")
        updates, params = [], []
        for field in ["display_name", "kube_context", "namespace", "alertmanager_url",
                       "service_account", "mcp_server_url"]:
            val = getattr(body, field, None)
            if val is not None:
                updates.append(f"{field}=?")
                params.append(val)
        if body.approval_mode is not None:
            updates.append("approval_mode=?")
            params.append(body.approval_mode.value)
        if updates:
            updates.append("updated_at=CURRENT_TIMESTAMP")
            params.append(env_id)
            db.execute(f"UPDATE environments SET {', '.join(updates)} WHERE id=?", params)
        row = db.execute("SELECT * FROM environments WHERE id=?", (env_id,)).fetchone()
        return _env_row_to_dict(row)


@router.delete("/{env_id}", summary="Delete an environment")
async def delete_environment(env_id: int):
    with get_db() as db:
        env = db.execute("SELECT id FROM environments WHERE id=?", (env_id,)).fetchone()
        if not env:
            raise HTTPException(404, "Environment not found")
        db.execute("DELETE FROM environment_group_members WHERE environment_id=?", (env_id,))
        db.execute("DELETE FROM environments WHERE id=?", (env_id,))
        return {"status": "deleted", "id": env_id}


# ── Environment Groups CRUD ──

@router.get("/groups", summary="List environment groups for an agent")
async def list_groups(agent: str = Query(...)):
    with get_db() as db:
        groups = db.execute(
            "SELECT * FROM environment_groups WHERE agent_name=? ORDER BY display_order, name",
            (agent,),
        ).fetchall()
        result = []
        for g in groups:
            members = db.execute(
                """SELECT e.* FROM environments e
                   JOIN environment_group_members m ON e.id = m.environment_id
                   WHERE m.group_id=?
                   ORDER BY m.display_order, e.name""",
                (g["id"],),
            ).fetchall()
            result.append({
                "id": g["id"], "name": g["name"], "display_name": g["display_name"],
                "agent_name": g["agent_name"],
                "display_order": g["display_order"] if "display_order" in g.keys() else 0,
                "environments": [_env_row_to_dict(m) for m in members],
                "created_by": g["created_by"], "created_at": g["created_at"],
                "updated_at": g["updated_at"],
            })
        return result


@router.post("/groups", summary="Create an environment group")
async def create_group(request: Request, body: EnvironmentGroupCreate):
    user = getattr(request.state, "user", None)
    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM environment_groups WHERE name=? AND agent_name=?",
            (body.name, body.agent_name),
        ).fetchone()
        if existing:
            raise HTTPException(400, f"Group '{body.name}' already exists for agent '{body.agent_name}'")
        db.execute(
            """INSERT INTO environment_groups
               (name, display_name, agent_name, display_order, created_by)
               VALUES (?,?,?,?,?)""",
            (body.name, body.display_name, body.agent_name, body.display_order,
             user.get("id") if user else None),
        )
        return {"status": "created", "name": body.name}


@router.patch("/groups/{group_id}", summary="Update an environment group")
async def update_group(group_id: int, body: EnvironmentGroupUpdate):
    with get_db() as db:
        g = db.execute("SELECT id FROM environment_groups WHERE id=?", (group_id,)).fetchone()
        if not g:
            raise HTTPException(404, "Group not found")
        updates, params = [], []
        if body.display_name is not None:
            updates.append("display_name=?")
            params.append(body.display_name)
        if body.display_order is not None:
            updates.append("display_order=?")
            params.append(body.display_order)
        if updates:
            updates.append("updated_at=CURRENT_TIMESTAMP")
            params.append(group_id)
            db.execute(f"UPDATE environment_groups SET {', '.join(updates)} WHERE id=?", params)
        return {"status": "updated", "id": group_id}


@router.delete("/groups/{group_id}", summary="Delete an environment group")
async def delete_group(group_id: int):
    with get_db() as db:
        g = db.execute("SELECT id FROM environment_groups WHERE id=?", (group_id,)).fetchone()
        if not g:
            raise HTTPException(404, "Group not found")
        db.execute("DELETE FROM environment_group_members WHERE group_id=?", (group_id,))
        db.execute("DELETE FROM environment_groups WHERE id=?", (group_id,))
        return {"status": "deleted", "id": group_id}


# ── Group Membership ──

@router.put("/groups/{group_id}/members", summary="Set group member environments")
async def set_group_members(group_id: int, body: GroupMembersUpdate):
    with get_db() as db:
        g = db.execute("SELECT id FROM environment_groups WHERE id=?", (group_id,)).fetchone()
        if not g:
            raise HTTPException(404, "Group not found")
        db.execute("DELETE FROM environment_group_members WHERE group_id=?", (group_id,))
        for i, env_id in enumerate(body.environment_ids):
            db.execute(
                "INSERT INTO environment_group_members (group_id, environment_id, display_order) VALUES (?,?,?)",
                (group_id, env_id, i),
            )
        return {"status": "updated", "group_id": group_id, "member_count": len(body.environment_ids)}


# ── Promotions ──

@promote_router.post("/{alert_id}/promote", summary="Promote alert to environments")
async def promote_alert(request: Request, alert_id: int, body: PromoteRequest):
    user = getattr(request.state, "user", None)
    user_id = user.get("id") if user else None

    with get_db() as db:
        alert = db.execute("SELECT * FROM processed_alerts WHERE id=?", (alert_id,)).fetchone()
        if not alert:
            raise HTTPException(404, "Alert not found")

        target_env_ids = set(body.environment_ids)

        for gid in body.group_ids:
            members = db.execute(
                "SELECT environment_id FROM environment_group_members WHERE group_id=?", (gid,)
            ).fetchall()
            for m in members:
                target_env_ids.add(m["environment_id"])

        if not target_env_ids:
            raise HTTPException(400, "No target environments specified")

        envs = db.execute(
            f"SELECT * FROM environments WHERE id IN ({','.join('?' for _ in target_env_ids)})",
            list(target_env_ids),
        ).fetchall()

        now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        promotions = []

        for env in envs:
            group_id = None
            for gid in body.group_ids:
                is_member = db.execute(
                    "SELECT 1 FROM environment_group_members WHERE group_id=? AND environment_id=?",
                    (gid, env["id"]),
                ).fetchone()
                if is_member:
                    group_id = gid
                    break

            if body.execute_immediately and env["approval_mode"] == "auto-execute":
                status = "running"
                started = now
            else:
                status = "pending"
                started = None

            db.execute(
                """INSERT INTO promotions
                   (alert_id, environment_id, group_id, initiated_by, status, started_at, created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (alert_id, env["id"], group_id, user_id, status, started, now),
            )
            promo = db.execute(
                "SELECT * FROM promotions WHERE alert_id=? AND environment_id=? ORDER BY id DESC LIMIT 1",
                (alert_id, env["id"]),
            ).fetchone()

            promotions.append({
                "id": promo["id"],
                "alert_id": alert_id,
                "environment_id": env["id"],
                "environment_name": env["name"],
                "environment_display_name": env["display_name"],
                "group_id": group_id,
                "status": status,
                "mcp_server_url": env["mcp_server_url"] if "mcp_server_url" in env.keys() else "",
                "approval_mode": env["approval_mode"],
            })

        return {
            "status": "promoted",
            "alert_id": alert_id,
            "total_environments": len(promotions),
            "promotions": promotions,
        }


@promote_router.get("/{alert_id}/promotions", summary="Get promotion history for an alert")
async def get_promotions(alert_id: int):
    with get_db() as db:
        rows = db.execute(
            """SELECT p.*, e.name as env_name, e.display_name as env_display_name,
                      u.email as initiated_by_email
               FROM promotions p
               LEFT JOIN environments e ON p.environment_id = e.id
               LEFT JOIN users u ON p.initiated_by = u.id
               WHERE p.alert_id=?
               ORDER BY p.created_at DESC""",
            (alert_id,),
        ).fetchall()
        return [
            {
                "id": r["id"], "alert_id": r["alert_id"],
                "environment_id": r["environment_id"],
                "environment_name": r["env_name"] or "",
                "environment_display_name": r["env_display_name"] or "",
                "group_id": r["group_id"] if "group_id" in r.keys() else None,
                "initiated_by": r["initiated_by"],
                "initiated_by_email": r["initiated_by_email"] or "",
                "status": r["status"],
                "execution_log": r["execution_log"] or "",
                "started_at": r["started_at"],
                "completed_at": r["completed_at"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]


@promote_router.patch("/{alert_id}/promotions/{promo_id}", summary="Update promotion status")
async def update_promotion(alert_id: int, promo_id: int, status: str = Query(...),
                           execution_log: str = Query("")):
    with get_db() as db:
        promo = db.execute(
            "SELECT * FROM promotions WHERE id=? AND alert_id=?", (promo_id, alert_id)
        ).fetchone()
        if not promo:
            raise HTTPException(404, "Promotion not found")
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        updates = ["status=?"]
        params = [status]
        if execution_log:
            updates.append("execution_log=?")
            params.append(execution_log)
        if status in ("success", "failed", "skipped"):
            updates.append("completed_at=?")
            params.append(now)
        if status == "running" and not promo["started_at"]:
            updates.append("started_at=?")
            params.append(now)
        params.extend([promo_id, alert_id])
        db.execute(
            f"UPDATE promotions SET {', '.join(updates)} WHERE id=? AND alert_id=?",
            params,
        )
        return {"status": "updated", "promotion_id": promo_id}
