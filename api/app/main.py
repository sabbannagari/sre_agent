"""Agentic Alert Dashboard API — modular FastAPI application."""

import uuid
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from database import init_db
from auth import get_current_user, PUBLIC_PATHS, POLLER_PREFIXES, is_poller_request
from rbac import (
    get_rbac_config, check_permission, effective_role_for_agent,
    get_resolved_permissions, rbac_error,
)
from route_permissions import match_route

import routes_alerts
import routes_runbooks
import routes_agents
import routes_auth
import routes_stats
import routes_environments

app = FastAPI(
    title="Agentic Alert Dashboard API",
    description=(
        "Backend API for the Agentic SRE Alert Dashboard.\n\n"
        "**Authentication:** JWT via `agentic_session` cookie or `Authorization: Bearer <token>` header.\n\n"
        "**RBAC:** Agent-scoped roles defined in rbac.json. "
        "Permissions resolved per-request from route_permissions.py mapping."
    ),
    version="3.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

init_db()
get_rbac_config()


def _extract_agent(request: Request, agent_from: str | None) -> str | None:
    """Pull agent name from the request based on the agent_from spec."""
    if not agent_from:
        return None
    if agent_from.startswith("query."):
        param = agent_from.split(".", 1)[1]
        return request.query_params.get(param)
    return None


@app.middleware("http")
async def auth_and_rbac_middleware(request: Request, call_next):
    path = request.url.path.rstrip("/")
    method = request.method.upper()
    request_id = f"req_{uuid.uuid4().hex[:12]}"

    # 1. Public paths — no auth needed
    if path in PUBLIC_PATHS:
        response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        return response

    # 2. Poller paths — bypass auth only with valid poller API key
    for prefix in POLLER_PREFIXES:
        if path.startswith(prefix) and is_poller_request(request):
            response = await call_next(request)
            response.headers["X-Request-Id"] = request_id
            return response

    # 3. Authenticate
    user = get_current_user(request)
    if not user:
        if path.startswith("/api/"):
            resp = rbac_error(
                "AUTHENTICATION_REQUIRED", 401,
                "Authentication required. Provide a valid session cookie or Bearer token.",
                hint="Sign in at the login page or provide an Authorization: Bearer header.",
            )
            resp.headers["X-Request-Id"] = request_id
            return resp
        return await call_next(request)

    request.state.user = user

    # 4. RBAC gate — check route_permissions mapping
    route_meta = match_route(method, path)
    if route_meta:
        user_roles = user.get("roles", [])
        if not user_roles:
            old_role = user.get("role", "reader")
            if old_role == "superadmin":
                old_role = "super_admin"
            user_roles = [{"role": old_role, "agent": None}]

        required_perm = route_meta["permission"]
        agent_name = _extract_agent(request, route_meta.get("agent_from"))

        if not check_permission(user_roles, required_perm, agent_name):
            cfg = get_rbac_config()
            perm_desc = cfg.get("permissions", {}).get(required_perm, {}).get("description", required_perm)
            eff_role = effective_role_for_agent(user_roles, agent_name) if agent_name else None

            if agent_name and any(a.get("agent") and a["agent"] != agent_name for a in user_roles):
                code = "AGENT_ACCESS_DENIED"
                user_agents = [a["agent"] for a in user_roles if a.get("agent")]
                message = (f"You have permissions for agent(s) {user_agents}, "
                           f"but this resource belongs to agent '{agent_name}'.")
                hint = f"Ask a Super Admin or the {agent_name} Admin to grant you access."
            else:
                code = "PERMISSION_DENIED"
                message = f"You don't have permission to '{perm_desc}'."
                hint = "Contact your Agent Admin or Super Admin for access."

            resp = rbac_error(
                code, 403, message,
                detail={
                    "required_permission": required_perm,
                    "agent": agent_name,
                    "your_roles": user_roles,
                    "your_effective_role": eff_role,
                    "path": path,
                    "method": method,
                },
                hint=hint,
            )
            resp.headers["X-Request-Id"] = request_id
            return resp

    # 5. Proceed to route handler
    response = await call_next(request)

    user_roles = user.get("roles", [])
    roles_display = ",".join(
        f"{r['agent']}:{r['role']}" if r.get("agent") else r["role"]
        for r in user_roles
    ) if user_roles else user.get("role", "reader")

    response.headers["X-Request-Id"] = request_id
    response.headers["X-User-Id"] = str(user.get("id", ""))
    response.headers["X-User-Roles"] = roles_display
    return response


app.include_router(routes_alerts.router)
app.include_router(routes_runbooks.router)
app.include_router(routes_agents.router)
app.include_router(routes_auth.router)
app.include_router(routes_stats.router)
app.include_router(routes_environments.router)
app.include_router(routes_environments.promote_router)
