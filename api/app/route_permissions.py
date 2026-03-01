"""Centralised route → permission mapping.

The middleware consults this table BEFORE the request reaches any route handler.
Route files stay untouched — no decorators, no RBAC imports.

Each entry:
  (http_method, path_pattern) → {
      "permission":  the rbac.json permission key required,
      "agent_from":  where to extract the agent name for scope checks
                     ("query.agent", "path.name", None for system-wide),
  }

Path patterns use {param} for path parameters — the middleware converts them
to a simple regex for matching.
"""

ROUTE_PERMISSION_MAP: list[tuple[str, str, dict]] = [
    # ── Alerts ──
    ("GET",   "/api/runs",                     {"permission": "alerts.read",    "agent_from": "query.agent"}),
    ("GET",   "/api/alerts",                   {"permission": "alerts.read",    "agent_from": "query.agent"}),
    ("GET",   "/api/alerts/{alert_id}",        {"permission": "alerts.read",    "agent_from": None}),
    ("PATCH", "/api/alerts/{alert_id}",        {"permission": "alerts.write",   "agent_from": None}),
    ("POST",  "/api/alerts/{alert_id}/resolve",{"permission": "alerts.resolve", "agent_from": None}),

    # ── Runbooks ──
    ("GET",   "/api/runbooks",                 {"permission": "runbooks.read",  "agent_from": "query.agent"}),
    ("PATCH", "/api/runbook/{alertname}",      {"permission": "runbooks.write", "agent_from": None}),

    # ── Agent Configs ──
    ("GET",   "/api/agents",                   {"permission": "alerts.read",    "agent_from": None}),
    ("GET",   "/api/agents/discovered",        {"permission": "alerts.read",    "agent_from": None}),
    ("GET",   "/api/agents/export/values",     {"permission": "agents.export",  "agent_from": None}),
    ("GET",   "/api/agents/{name}",            {"permission": "alerts.read",    "agent_from": None}),
    ("POST",  "/api/agents",                   {"permission": "agents.configure","agent_from": None}),
    ("DELETE","/api/agents/{name}",            {"permission": "agents.delete",  "agent_from": None}),

    # ── Stats ──
    ("GET",   "/api/stats",                    {"permission": "alerts.read",    "agent_from": "query.agent"}),

    # ── User Management ──
    ("GET",   "/api/auth/users",               {"permission": "users.list_all",          "agent_from": None}),
    ("GET",   "/api/auth/users/roles/{user_id}",{"permission": "users.list_all",         "agent_from": None}),
    ("POST",  "/api/auth/users/invite",        {"permission": "users.invite_agent",      "agent_from": None}),
    ("GET",   "/api/auth/users/invitations",   {"permission": "users.list_agent",        "agent_from": None}),
    ("DELETE","/api/auth/users/invitations/{invite_id}",{"permission": "users.invite_agent","agent_from": None}),
    ("PATCH", "/api/auth/users/{user_id}/role",{"permission": "users.change_agent_role", "agent_from": None}),
    ("DELETE","/api/auth/users/{user_id}",     {"permission": "users.delete",            "agent_from": None}),

    # ── OAuth Config ──
    ("GET",   "/api/auth/oauth/configs",       {"permission": "oauth.configure", "agent_from": None}),
    ("POST",  "/api/auth/oauth/configs",       {"permission": "oauth.configure", "agent_from": None}),

    # ── SMTP Config ──
    ("GET",   "/api/auth/smtp/config",         {"permission": "smtp.configure",  "agent_from": None}),
    ("POST",  "/api/auth/smtp/config",         {"permission": "smtp.configure",  "agent_from": None}),
    ("POST",  "/api/auth/smtp/test",           {"permission": "smtp.configure",  "agent_from": None}),

    # ── Environments ──
    ("GET",   "/api/environments",             {"permission": "environments.read",        "agent_from": "query.agent"}),
    ("POST",  "/api/environments",             {"permission": "environments.create_own",  "agent_from": None}),
    ("PATCH", "/api/environments/{env_id}",    {"permission": "environments.edit_own",    "agent_from": None}),
    ("DELETE","/api/environments/{env_id}",    {"permission": "environments.delete_own",  "agent_from": None}),

    # ── Environment Groups ──
    ("GET",   "/api/environments/groups",                   {"permission": "environment_groups.read",       "agent_from": "query.agent"}),
    ("POST",  "/api/environments/groups",                   {"permission": "environment_groups.create_own", "agent_from": None}),
    ("PATCH", "/api/environments/groups/{group_id}",        {"permission": "environment_groups.edit_own",   "agent_from": None}),
    ("DELETE","/api/environments/groups/{group_id}",        {"permission": "environment_groups.delete_own", "agent_from": None}),
    ("PUT",   "/api/environments/groups/{group_id}/members",{"permission": "environment_groups.edit_own",   "agent_from": None}),

    # ── Promotions ──
    ("POST",  "/api/alerts/{alert_id}/promote",                    {"permission": "alerts.promote", "agent_from": None}),
    ("GET",   "/api/alerts/{alert_id}/promotions",                 {"permission": "alerts.read",    "agent_from": None}),
    ("PATCH", "/api/alerts/{alert_id}/promotions/{promo_id}",      {"permission": "alerts.promote", "agent_from": None}),
]


import re

_compiled_routes: list[tuple[str, re.Pattern, dict]] | None = None


def _compile():
    global _compiled_routes
    if _compiled_routes is not None:
        return
    _compiled_routes = []
    for method, pattern, meta in ROUTE_PERMISSION_MAP:
        regex = re.sub(r"\{[^}]+\}", r"[^/]+", pattern)
        _compiled_routes.append((method.upper(), re.compile(f"^{regex}$"), meta))


def match_route(method: str, path: str) -> dict | None:
    """Return permission metadata if this route requires RBAC, else None."""
    _compile()
    clean_path = path.rstrip("/")
    method_upper = method.upper()
    for route_method, regex, meta in _compiled_routes:
        if route_method == method_upper and regex.match(clean_path):
            return meta
    return None
