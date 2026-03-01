"""RBAC engine — loads rbac.json, resolves permissions, provides helpers.

Permission enforcement is handled centrally by the middleware (main.py)
using the route map in route_permissions.py. This module provides:
  - Config loading (rbac.json)
  - Permission resolution (inherits, role hierarchy)
  - Scope helpers (visible_agents, effective_role_for_agent)
  - Inline agent-scope checks for write operations (check_permission)
  - Structured error response builder (rbac_error)
"""

import os
import json
import time
import uuid
from fastapi import Request
from fastapi.responses import JSONResponse

RBAC_CONFIG_PATH = os.getenv("RBAC_CONFIG_PATH", "/config/rbac.json")
_FALLBACK_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config", "rbac.json")

_rbac_cache: dict | None = None
_resolved_permissions: dict[str, set[str]] = {}


def _load_config() -> dict:
    path = RBAC_CONFIG_PATH if os.path.exists(RBAC_CONFIG_PATH) else _FALLBACK_PATH
    with open(path) as f:
        return json.load(f)


def get_rbac_config() -> dict:
    global _rbac_cache, _resolved_permissions
    if _rbac_cache is None:
        _rbac_cache = _load_config()
        _resolved_permissions = _resolve_all_permissions(_rbac_cache)
    return _rbac_cache


def _resolve_all_permissions(cfg: dict) -> dict[str, set[str]]:
    """Flatten inherits chains to build effective permission set per role."""
    roles = cfg.get("roles", {})
    resolved: dict[str, set[str]] = {}

    def _resolve(role_name: str) -> set[str]:
        if role_name in resolved:
            return resolved[role_name]
        role_def = roles.get(role_name, {})
        perms = set(role_def.get("permissions", []))
        for parent in role_def.get("inherits", []):
            perms |= _resolve(parent)
        resolved[role_name] = perms
        return perms

    for name in roles:
        _resolve(name)
    return resolved


def get_resolved_permissions(role_name: str) -> set[str]:
    get_rbac_config()
    return _resolved_permissions.get(role_name, set())


def get_role_def(role_name: str) -> dict:
    cfg = get_rbac_config()
    return cfg.get("roles", {}).get(role_name, {})


def get_defaults() -> dict:
    cfg = get_rbac_config()
    return cfg.get("defaults", {})


# ── Permission checking ──

def check_permission(user_roles: list[dict], required_permission: str,
                     agent_name: str | None = None) -> bool:
    """
    Check if a user with the given role assignments has the required permission.

    user_roles: [{"role": "admin", "agent": "sre"}, ...]
    required_permission: e.g. "alerts.write"
    agent_name: the agent the resource belongs to (None for system-wide)
    """
    cfg = get_rbac_config()
    perm_def = cfg.get("permissions", {}).get(required_permission, {})
    scope_check = perm_def.get("scope_check")

    for assignment in user_roles:
        role_name = assignment.get("role", "")
        role_def = cfg.get("roles", {}).get(role_name, {})
        if not role_def:
            continue

        perms = get_resolved_permissions(role_name)
        if required_permission not in perms:
            continue

        if role_def.get("scope") == "system":
            return True

        assigned_agent = assignment.get("agent")
        if scope_check == "own_agent":
            if agent_name is None or assigned_agent == agent_name:
                return True
        else:
            if agent_name is None or assigned_agent == agent_name:
                return True

    return False


def visible_agents(user_roles: list[dict], all_agents: list[str]) -> list[str]:
    """Return list of agent names the user can see."""
    cfg = get_rbac_config()
    visible = set()

    for assignment in user_roles:
        role_name = assignment.get("role", "")
        role_def = cfg.get("roles", {}).get(role_name, {})
        access = role_def.get("implied_agent_access", "own_only")

        if access in ("all", "all_read"):
            return list(all_agents)
        elif access == "own_only":
            agent = assignment.get("agent")
            if agent:
                visible.add(agent)

    return [a for a in all_agents if a in visible]


def effective_role_for_agent(user_roles: list[dict], agent_name: str) -> str | None:
    """Return the highest role the user has for a specific agent."""
    cfg = get_rbac_config()
    hierarchy = cfg.get("role_hierarchy", [])

    best_idx = -1
    best_role = None

    for assignment in user_roles:
        role_name = assignment.get("role", "")
        role_def = cfg.get("roles", {}).get(role_name, {})
        if not role_def:
            continue

        if role_def.get("scope") == "system":
            idx = hierarchy.index(role_name) if role_name in hierarchy else len(hierarchy)
            if best_idx < 0 or idx < best_idx:
                best_idx = idx
                best_role = role_name
        elif assignment.get("agent") == agent_name:
            idx = hierarchy.index(role_name) if role_name in hierarchy else len(hierarchy)
            if best_idx < 0 or idx < best_idx:
                best_idx = idx
                best_role = role_name

    return best_role


# ── Structured error responses ──

def rbac_error(code: str, status: int, message: str, detail: dict | None = None,
               hint: str = "") -> JSONResponse:
    body = {
        "error": {
            "code": code,
            "status": status,
            "message": message,
            "detail": detail or {},
            "hint": hint,
            "request_id": f"req_{uuid.uuid4().hex[:12]}",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    }
    return JSONResponse(status_code=status, content=body)


def build_ui_capabilities(user_roles: list[dict], all_agents: list[str]) -> dict:
    """
    Compute every boolean the UI needs. The frontend does ZERO permission
    logic — it only reads these booleans to show/hide elements.
    """
    vis = visible_agents(user_roles, all_agents)

    agent_caps = {}
    any_can_configure = False
    for agent_name in all_agents:
        is_visible = agent_name in vis
        eff = effective_role_for_agent(user_roles, agent_name)
        can_cfg = (check_permission(user_roles, "agents.configure", None) or
                   check_permission(user_roles, "agents.configure_own", agent_name))
        if can_cfg:
            any_can_configure = True
        agent_caps[agent_name] = {
            "visible": is_visible,
            "effective_role": eff,
            "can_read_alerts":         check_permission(user_roles, "alerts.read", agent_name),
            "can_write_alerts":        check_permission(user_roles, "alerts.write", agent_name),
            "can_resolve":             check_permission(user_roles, "alerts.resolve", agent_name),
            "can_promote":             check_permission(user_roles, "alerts.promote", agent_name),
            "can_read_runbooks":       check_permission(user_roles, "runbooks.read", agent_name),
            "can_write_runbooks":      check_permission(user_roles, "runbooks.write", agent_name),
            "can_configure":           can_cfg,
            "can_manage_environments": (check_permission(user_roles, "environments.create_own", agent_name) or
                                        check_permission(user_roles, "environments.create_any", None)),
            "can_manage_users":        (check_permission(user_roles, "users.invite_agent", agent_name) or
                                        check_permission(user_roles, "users.invite_any_role", None)),
        }

    can_list_all_users = check_permission(user_roles, "users.list_all", None)
    can_invite = (check_permission(user_roles, "users.invite_any_role", None) or
                  check_permission(user_roles, "users.invite_agent", None))
    can_create_agents = check_permission(user_roles, "agents.create", None)
    can_delete_agents = check_permission(user_roles, "agents.delete", None)
    can_export_agents = check_permission(user_roles, "agents.export", None)

    any_can_manage_envs = any(
        (agent_caps.get(a, {}).get("can_manage_environments", False))
        for a in all_agents
    )

    system_caps = {
        "show_admin_panel":       can_list_all_users or can_invite or any_can_configure or can_create_agents or any_can_manage_envs,
        "show_agents_tab":        can_create_agents or any_can_configure,
        "show_users_tab":         can_list_all_users or can_invite,
        "show_environments_tab":  any_can_manage_envs,
        "can_manage_users":       can_list_all_users,
        "can_invite_users":       can_invite,
        "can_invite_system_roles": check_permission(user_roles, "users.invite_any_role", None),
        "can_change_any_role":    check_permission(user_roles, "users.change_any_role", None),
        "can_configure_oauth":    check_permission(user_roles, "oauth.configure", None),
        "can_configure_smtp":     check_permission(user_roles, "smtp.configure", None),
        "can_create_agents":      can_create_agents,
        "can_delete_agents":      can_delete_agents,
        "can_export_agents":      can_export_agents,
        "can_configure_rbac":     check_permission(user_roles, "rbac.configure", None),
    }

    return {"agents": agent_caps, "system": system_caps}


def get_user_roles_from_request(request: Request) -> list[dict]:
    """Extract user roles from request state, with v1 fallback."""
    user = getattr(request.state, "user", None)
    if not user:
        return []
    roles = user.get("roles", [])
    if not roles:
        old_role = user.get("role", "reader")
        if old_role == "superadmin":
            old_role = "super_admin"
        roles = [{"role": old_role, "agent": None}]
    return roles


def get_agent_filter_clause(user_roles: list[dict], all_agents: list[str],
                            column: str = "agent") -> tuple[str, list]:
    """
    Build SQL WHERE clause to filter by visible agents.
    Returns (clause_str, params).
    """
    vis = visible_agents(user_roles, all_agents)
    if set(vis) >= set(all_agents):
        return "", []
    if not vis:
        return f"AND 1=0", []
    placeholders = ",".join("?" for _ in vis)
    return f"AND {column} IN ({placeholders})", list(vis)
