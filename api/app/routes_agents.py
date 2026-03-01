"""Agent configuration CRUD + values export.

RBAC gate is handled by middleware. Additional scope checks inline.
"""

from fastapi import APIRouter, Request, HTTPException
from database import get_db
from models import AgentConfigSave
from rbac import get_user_roles_from_request, check_permission, rbac_error

router = APIRouter(prefix="/api", tags=["Agent Configs"])


def _mask_agent(row: dict) -> dict:
    d = dict(row)
    d["api_key_set"] = bool(d.get("api_key"))
    d["api_key"] = "********" if d.get("api_key") else ""
    return d


@router.get("/agents", summary="List all agent configs")
async def list_agents(request: Request):
    with get_db() as db:
        rows = db.execute("SELECT * FROM agent_configs ORDER BY is_classifier DESC, agent_name").fetchall()
        return {"agents": [_mask_agent(r) for r in rows]}


@router.get("/agents/discovered", summary="List agents found in alert data")
async def discovered_agents(request: Request):
    with get_db() as db:
        rows = db.execute(
            "SELECT DISTINCT agent FROM processed_alerts WHERE agent IS NOT NULL AND agent != '' ORDER BY agent"
        ).fetchall()
        cfg_rows = db.execute("SELECT agent_name FROM agent_configs").fetchall()
        configured = {r["agent_name"] for r in cfg_rows}
        from_alerts = [r["agent"] for r in rows]
        all_agents = list(dict.fromkeys(from_alerts + list(configured)))
        return {"agents": [{"agent_name": a, "configured": a in configured} for a in sorted(all_agents)]}


@router.get("/agents/export/values", summary="Export poller values.yaml")
async def export_values(request: Request):
    with get_db() as db:
        rows = db.execute("SELECT * FROM agent_configs ORDER BY is_classifier DESC, agent_name").fetchall()
        if not rows:
            raise HTTPException(404, "No agents configured")

        agents = [dict(r) for r in rows]
        classifier = next((a for a in agents if a["is_classifier"]), None)

        providers = {}
        for a in agents:
            p = a["provider"]
            if p == "azure" and p not in providers:
                providers[p] = {"endpoint": a["endpoint_url"], "apiVersion": a["api_version"]}
            elif p == "ollama" and p not in providers:
                providers[p] = {"baseUrl": a["endpoint_url"]}
            elif p == "openai" and p not in providers:
                providers[p] = {"baseUrl": a["endpoint_url"] or "https://api.openai.com/v1"}

        lines = ["# Auto-generated poller values from Admin UI"]
        lines.append(f'classifierAgent: "{classifier["agent_name"]}"' if classifier else 'classifierAgent: ""')
        lines.append("")
        lines.append("agents:")
        for a in agents:
            lines.append(f"  {a['agent_name']}:")
            lines.append(f'    provider: "{a["provider"]}"')
            lines.append(f'    model: "{a["model"]}"')
            lines.append(f"    temperature: {a['temperature']}")
            lines.append(f"    maxTokens: {a['max_tokens']}")
            lines.append(f'    prompt: "{a["prompt"]}"')

        lines.append("")
        lines.append("providers:")
        for pname, pcfg in providers.items():
            lines.append(f"  {pname}:")
            for k, v in pcfg.items():
                lines.append(f'    {k}: "{v}"')

        return {"yaml": "\n".join(lines), "agents": agents}


@router.get("/agents/{name}", summary="Get agent config by name")
async def get_agent(request: Request, name: str):
    with get_db() as db:
        row = db.execute("SELECT * FROM agent_configs WHERE agent_name=?", (name,)).fetchone()
        if not row:
            raise HTTPException(404, "Agent not found")
        return _mask_agent(row)


@router.post("/agents", summary="Create or update agent config")
async def save_agent(request: Request, body: AgentConfigSave):
    name = body.agent_name.strip()
    if not name:
        raise HTTPException(400, "agent_name required")

    user_roles = get_user_roles_from_request(request)
    if not check_permission(user_roles, "agents.configure", None):
        if not check_permission(user_roles, "agents.configure_own", name):
            return rbac_error(
                "PERMISSION_DENIED", 403,
                f"You don't have permission to configure agent '{name}'.",
                hint=f"You need 'admin' role for agent '{name}' or 'super_admin'.",
            )

    with get_db() as db:
        existing = db.execute("SELECT * FROM agent_configs WHERE agent_name=?", (name,)).fetchone()
        if existing:
            sets, params = [], []
            for field in ["prompt", "provider", "model", "endpoint_url", "api_version", "temperature", "max_tokens", "is_classifier"]:
                val = getattr(body, field, None)
                if val is not None:
                    sets.append(f"{field}=?")
                    params.append(val)
            if body.api_key and body.api_key != "********":
                sets.append("api_key=?")
                params.append(body.api_key)
            sets.append("updated_at=CURRENT_TIMESTAMP")
            params.append(name)
            db.execute(f"UPDATE agent_configs SET {', '.join(sets)} WHERE agent_name=?", params)
            return {"status": "updated", "agent_name": name}
        else:
            db.execute(
                """INSERT INTO agent_configs
                (agent_name,prompt,provider,model,endpoint_url,api_key,api_version,temperature,max_tokens,is_classifier)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (name, body.prompt, body.provider, body.model, body.endpoint_url,
                 body.api_key, body.api_version, body.temperature, body.max_tokens, body.is_classifier),
            )
            return {"status": "created", "agent_name": name}


@router.delete("/agents/{name}", summary="Delete agent config")
async def delete_agent(request: Request, name: str):
    with get_db() as db:
        row = db.execute("SELECT * FROM agent_configs WHERE agent_name=?", (name,)).fetchone()
        if not row:
            raise HTTPException(404, "Agent not found")
        db.execute("DELETE FROM agent_configs WHERE agent_name=?", (name,))
        return {"status": "deleted", "agent_name": name}
