"""Authentication, OAuth, user-management, and email invitation endpoints — RBAC v2.

RBAC gate for admin/super_admin routes is handled centrally by middleware
via route_permissions.py. This file only uses rbac helpers for inline scope checks.
"""

import os
import time
import secrets
import smtplib
import json
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import httpx
from fastapi import APIRouter, Request, Query, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse
from database import get_db, get_user_roles
from auth import (
    create_token, create_session_token, hash_password, verify_password,
    get_current_user, COOKIE_NAME,
)
from models import (
    LoginRequest, SetupRequest, InviteRequest, InviteAcceptRequest,
    RoleUpdate, UserResponse, AuthMeResponse, AuthProvidersResponse,
    OAuthConfigRequest, OAuthConfigResponse, RoleAssignment,
    SmtpConfigRequest, SmtpConfigResponse,
)
from rbac import (
    get_user_roles_from_request, get_rbac_config,
    check_permission, visible_agents, get_resolved_permissions,
    build_ui_capabilities, rbac_error,
)

router = APIRouter(prefix="/api/auth", tags=["Auth"])

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"

MS_AUTH_URL_TPL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize"
MS_TOKEN_URL_TPL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
MS_USERINFO_URL = "https://graph.microsoft.com/v1.0/me"

INVITE_EXPIRY_HOURS = int(os.getenv("INVITE_EXPIRY_HOURS", "48"))


def _set_session_cookie(response, user_row, db):
    roles = get_user_roles(db, user_row["id"])
    token = create_session_token(user_row, roles)
    response.set_cookie(
        COOKIE_NAME, token, httponly=True, samesite="lax",
        secure=True, max_age=86400, path="/",
    )
    return response


def _get_all_agent_keys() -> list[str]:
    with get_db() as db:
        alert_agents = db.execute(
            "SELECT DISTINCT agent FROM processed_alerts WHERE agent IS NOT NULL AND agent != ''"
        ).fetchall()
        cfg_agents = db.execute("SELECT agent_name FROM agent_configs").fetchall()
        all_set = set(r["agent"] for r in alert_agents) | set(r["agent_name"] for r in cfg_agents)
        return sorted(all_set)


def _get_oauth_config(provider: str):
    with get_db() as db:
        row = db.execute("SELECT * FROM oauth_configs WHERE provider=? AND enabled=1", (provider,)).fetchone()
        if not row:
            raise HTTPException(400, f"{provider} OAuth is not configured")
        return dict(row)


def _get_smtp_config() -> dict | None:
    with get_db() as db:
        row = db.execute("SELECT value FROM app_configs WHERE key='smtp'").fetchone()
        if row:
            return json.loads(row["value"])
    host = os.getenv("SMTP_HOST", "")
    if host:
        return {
            "host": host,
            "port": int(os.getenv("SMTP_PORT", "587")),
            "username": os.getenv("SMTP_USER", ""),
            "password": os.getenv("SMTP_PASSWORD", ""),
            "from_address": os.getenv("SMTP_FROM", os.getenv("SMTP_USER", "")),
            "use_tls": os.getenv("SMTP_TLS", "true").lower() == "true",
        }
    return None


def _send_invite_email(to_email: str, to_name: str, invite_token: str, invited_by: str):
    smtp_cfg = _get_smtp_config()
    if not smtp_cfg:
        raise HTTPException(400, "SMTP is not configured.")

    base_url = os.getenv("APP_BASE_URL", "")
    if not base_url:
        with get_db() as db:
            row = db.execute("SELECT value FROM app_configs WHERE key='base_url'").fetchone()
            base_url = row["value"] if row else "https://{{APP_HOSTNAME}}"

    invite_link = f"{base_url}?invite={invite_token}"
    display_name = to_name or to_email.split("@")[0]

    html_body = f"""
    <div style="font-family:sans-serif;max-width:500px;margin:0 auto;padding:24px">
      <div style="background:#080943;padding:20px;border-radius:12px 12px 0 0;text-align:center">
        <h1 style="color:#8AF0E6;margin:0;font-size:20px">Agentic Alert Dashboard</h1>
      </div>
      <div style="background:#f9fafb;padding:24px;border:1px solid #e5e7eb;border-top:none;border-radius:0 0 12px 12px">
        <p style="color:#080943;font-size:16px;margin-top:0">Hi {display_name},</p>
        <p style="color:#374151;font-size:14px">{invited_by} has invited you to join the <strong>Agentic Alert Dashboard</strong>.</p>
        <p style="color:#374151;font-size:14px">Click the button below to set your password and activate your account:</p>
        <div style="text-align:center;margin:24px 0">
          <a href="{invite_link}" style="background:#00BFFF;color:#fff;padding:12px 32px;border-radius:8px;text-decoration:none;font-weight:600;font-size:14px;display:inline-block">Accept Invitation</a>
        </div>
        <p style="color:#9ca3af;font-size:12px">This link expires in {INVITE_EXPIRY_HOURS} hours.</p>
        <p style="color:#9ca3af;font-size:11px">If the button doesn't work, copy this URL:<br><code style="color:#6b7280;word-break:break-all">{invite_link}</code></p>
      </div>
    </div>
    """

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "You've been invited to Agentic Alert Dashboard"
    msg["From"] = smtp_cfg["from_address"] or smtp_cfg["username"]
    msg["To"] = to_email
    msg.attach(MIMEText(f"You've been invited by {invited_by}. Set your password here: {invite_link}", "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        if smtp_cfg["use_tls"]:
            server = smtplib.SMTP(smtp_cfg["host"], smtp_cfg["port"], timeout=10)
            server.starttls()
        else:
            server = smtplib.SMTP(smtp_cfg["host"], smtp_cfg["port"], timeout=10)
        if smtp_cfg["username"] and smtp_cfg["password"]:
            server.login(smtp_cfg["username"], smtp_cfg["password"])
        server.sendmail(msg["From"], [to_email], msg.as_string())
        server.quit()
    except Exception as e:
        raise HTTPException(500, f"Failed to send email: {str(e)}")


# ── Public ──

@router.get("/providers", summary="Available auth providers", response_model=AuthProvidersResponse)
async def providers():
    with get_db() as db:
        user_count = db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
        google = db.execute("SELECT enabled FROM oauth_configs WHERE provider='google'").fetchone()
        microsoft = db.execute("SELECT enabled FROM oauth_configs WHERE provider='microsoft'").fetchone()
        return AuthProvidersResponse(
            setup_required=user_count == 0,
            google=bool(google and google["enabled"]),
            microsoft=bool(microsoft and microsoft["enabled"]),
        )


@router.get("/me", summary="Current user info with RBAC UI capabilities")
async def me(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse(status_code=401, content={"detail": "Not authenticated"})

    roles = user.get("roles", [])
    if not roles:
        old_role = user.get("role", "reader")
        if old_role == "superadmin":
            old_role = "super_admin"
        roles = [{"role": old_role, "agent": None}]

    all_agent_keys = _get_all_agent_keys()
    ui = build_ui_capabilities(roles, all_agent_keys)

    return {
        "id": user.get("id"),
        "email": user.get("email"),
        "name": user.get("name"),
        "role": user.get("role", "reader"),
        "roles": [RoleAssignment(role=r["role"], agent=r.get("agent")).dict() for r in roles],
        "provider": user.get("provider", "local"),
        "ui": ui,
    }


@router.post("/setup", summary="Create first superadmin",
              description="Only works when no users exist. Creates the initial superadmin account.")
async def setup(body: SetupRequest):
    with get_db() as db:
        count = db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
        if count > 0:
            raise HTTPException(400, "Setup already completed")
        pw_hash, salt = hash_password(body.password)
        db.execute(
            "INSERT INTO users (email,name,password_hash,salt,role,provider) VALUES (?,?,?,?,?,?)",
            (body.email, body.name or body.email.split("@")[0], pw_hash, salt, "super_admin", "local"),
        )
        user = db.execute("SELECT * FROM users WHERE email=?", (body.email,)).fetchone()
        db.execute(
            "INSERT INTO user_roles (user_id, role, agent_name) VALUES (?, 'super_admin', NULL)",
            (user["id"],),
        )
        resp = _set_session_cookie(JSONResponse(content={"status": "created", "role": "super_admin"}), user, db)
        return resp


@router.post("/login", summary="Email/password login")
async def login(body: LoginRequest):
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE email=?", (body.email,)).fetchone()
        if not user:
            raise HTTPException(401, "Invalid credentials")
        if user["provider"] != "local" or not user["password_hash"]:
            raise HTTPException(401, f"This account uses {user['provider']} login")
        if not verify_password(body.password, user["password_hash"], user["salt"]):
            raise HTTPException(401, "Invalid credentials")
        db.execute("UPDATE users SET last_login=? WHERE id=?",
                   (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()), user["id"]))
        resp = _set_session_cookie(JSONResponse(content={"status": "ok"}), user, db)
        return resp


@router.post("/logout", summary="Clear session")
async def logout():
    resp = JSONResponse(content={"status": "logged_out"})
    resp.delete_cookie(COOKIE_NAME, path="/")
    return resp


# ── Invite ──

@router.get("/invite/info", summary="Get invite details by token")
async def invite_info(token: str = Query(...)):
    with get_db() as db:
        row = db.execute("SELECT * FROM invitations WHERE token=? AND accepted=0", (token,)).fetchone()
        if not row:
            raise HTTPException(404, "Invitation not found or already used")
        if row["expires_at"] < time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()):
            raise HTTPException(410, "Invitation has expired")
        return {
            "email": row["email"], "name": row["name"], "role": row["role"],
            "invited_by": row["invited_by"],
            "agent_name": row["agent_name"] if "agent_name" in row.keys() else None,
        }


@router.post("/invite/accept", summary="Accept invitation and set password")
async def invite_accept(body: InviteAcceptRequest):
    with get_db() as db:
        row = db.execute("SELECT * FROM invitations WHERE token=? AND accepted=0", (body.token,)).fetchone()
        if not row:
            raise HTTPException(404, "Invitation not found or already used")
        if row["expires_at"] < time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()):
            raise HTTPException(410, "Invitation has expired")

        existing = db.execute("SELECT id FROM users WHERE email=?", (row["email"],)).fetchone()
        if existing:
            raise HTTPException(400, "Account already exists for this email")

        pw_hash, salt = hash_password(body.password)
        name = body.name or row["name"] or row["email"].split("@")[0]
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())

        invite_role = row["role"] or "reader"
        invite_agent = row["agent_name"] if "agent_name" in row.keys() else None

        db.execute(
            "INSERT INTO users (email,name,password_hash,salt,role,provider,last_login) VALUES (?,?,?,?,?,?,?)",
            (row["email"], name, pw_hash, salt, invite_role, "local", now),
        )
        user = db.execute("SELECT * FROM users WHERE email=?", (row["email"],)).fetchone()

        db.execute(
            "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, ?, ?)",
            (user["id"], invite_role, invite_agent),
        )
        if invite_agent:
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'system_reader', NULL)",
                (user["id"],),
            )

        db.execute("UPDATE invitations SET accepted=1 WHERE id=?", (row["id"],))

        resp = _set_session_cookie(JSONResponse(content={"status": "created", "email": row["email"]}), user, db)
        return resp


# ── Google OAuth ──

@router.get("/google", summary="Redirect to Google OAuth")
async def google_login():
    cfg = _get_oauth_config("google")
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": cfg["redirect_uri"],
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
    }
    url = GOOGLE_AUTH_URL + "?" + "&".join(f"{k}={v}" for k, v in params.items())
    return RedirectResponse(url)


@router.get("/google/callback", summary="Google OAuth callback")
async def google_callback(code: str):
    cfg = _get_oauth_config("google")
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(GOOGLE_TOKEN_URL, data={
            "code": code, "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "redirect_uri": cfg["redirect_uri"], "grant_type": "authorization_code",
        })
        if token_resp.status_code != 200:
            raise HTTPException(400, "Failed to exchange code")
        tokens = token_resp.json()

        user_resp = await client.get(GOOGLE_USERINFO_URL,
                                     headers={"Authorization": f"Bearer {tokens['access_token']}"})
        if user_resp.status_code != 200:
            raise HTTPException(400, "Failed to get user info")
        info = user_resp.json()

    return await _oauth_upsert(info["email"], info.get("name", ""), "google", info["id"])


# ── Microsoft ──

@router.get("/microsoft", summary="Redirect to Microsoft OAuth")
async def microsoft_login():
    cfg = _get_oauth_config("microsoft")
    tenant = cfg.get("tenant_id") or "common"
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": cfg["redirect_uri"],
        "response_type": "code",
        "scope": "openid email profile User.Read",
    }
    url = MS_AUTH_URL_TPL.format(tenant=tenant) + "?" + "&".join(f"{k}={v}" for k, v in params.items())
    return RedirectResponse(url)


@router.get("/microsoft/callback", summary="Microsoft OAuth callback")
async def microsoft_callback(code: str):
    cfg = _get_oauth_config("microsoft")
    tenant = cfg.get("tenant_id") or "common"
    async with httpx.AsyncClient() as client:
        token_resp = await client.post(MS_TOKEN_URL_TPL.format(tenant=tenant), data={
            "code": code, "client_id": cfg["client_id"],
            "client_secret": cfg["client_secret"],
            "redirect_uri": cfg["redirect_uri"], "grant_type": "authorization_code",
            "scope": "openid email profile User.Read",
        })
        if token_resp.status_code != 200:
            raise HTTPException(400, "Failed to exchange code")
        tokens = token_resp.json()

        user_resp = await client.get(MS_USERINFO_URL,
                                     headers={"Authorization": f"Bearer {tokens['access_token']}"})
        if user_resp.status_code != 200:
            raise HTTPException(400, "Failed to get user info")
        info = user_resp.json()

    email = info.get("mail") or info.get("userPrincipalName", "")
    name = info.get("displayName", "")
    return await _oauth_upsert(email, name, "microsoft", info["id"])


async def _oauth_upsert(email: str, name: str, provider: str, provider_id: str):
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        if user:
            db.execute("UPDATE users SET last_login=?, provider_id=? WHERE id=?", (now, provider_id, user["id"]))
        else:
            db.execute(
                "INSERT INTO users (email,name,role,provider,provider_id,last_login) VALUES (?,?,?,?,?,?)",
                (email, name, "reader", provider, provider_id, now),
            )
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'system_reader', NULL)",
                (user["id"],),
            )
        user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        resp = _set_session_cookie(RedirectResponse("/", status_code=302), user, db)
        return resp


# ── User Management ──

@router.get("/users", summary="List all users")
async def list_users(request: Request):
    with get_db() as db:
        rows = db.execute(
            "SELECT id,email,name,role,provider,created_at,last_login FROM users ORDER BY created_at"
        ).fetchall()
        result = []
        for r in rows:
            roles = get_user_roles(db, r["id"])
            result.append({
                **dict(r),
                "roles": roles,
            })
        return result


@router.get("/users/roles/{user_id}", summary="Get roles for a user")
async def get_user_roles_endpoint(request: Request, user_id: int):
    with get_db() as db:
        user = db.execute("SELECT id, email, name FROM users WHERE id=?", (user_id,)).fetchone()
        if not user:
            raise HTTPException(404, "User not found")
        roles = get_user_roles(db, user_id)
        return {"user_id": user_id, "email": user["email"], "roles": roles}


@router.post("/users/invite", summary="Invite user (agent-scoped)")
async def invite_user(request: Request, body: InviteRequest):
    caller_user = getattr(request.state, "user", None)
    caller_roles = get_user_roles_from_request(request)

    with get_db() as db:
        existing = db.execute("SELECT id FROM users WHERE email=?", (body.email,)).fetchone()
        if existing:
            return rbac_error(
                "DUPLICATE_RESOURCE", 400,
                f"User '{body.email}' already exists.",
                hint="Use the role management endpoint to change their role.",
            )

        pending = db.execute("SELECT id FROM invitations WHERE email=? AND accepted=0 AND expires_at > ?",
                             (body.email, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()))).fetchone()
        if pending:
            return rbac_error(
                "DUPLICATE_RESOURCE", 400,
                f"An active invitation already exists for '{body.email}'.",
                hint="Revoke the existing invitation first.",
            )

        cfg = get_rbac_config()
        target_role = body.role
        target_agent = body.agent_name

        is_super = check_permission(caller_roles, "users.invite_any_role")
        if not is_super:
            allowed_max = cfg.get("defaults", {}).get("agent_admin_can_invite_max_role", "reader")
            hierarchy = cfg.get("role_hierarchy", [])
            t_idx = hierarchy.index(target_role) if target_role in hierarchy else len(hierarchy)
            m_idx = hierarchy.index(allowed_max) if allowed_max in hierarchy else len(hierarchy)
            if t_idx < m_idx:
                return rbac_error(
                    "ROLE_ESCALATION_DENIED", 403,
                    f"Agent admins can only invite up to '{allowed_max}' role.",
                    hint=f"Ask a Super Admin to invite users as '{target_role}'.",
                )

        token = secrets.token_urlsafe(32)
        expires = time.strftime("%Y-%m-%d %H:%M:%S",
                                time.gmtime(time.time() + INVITE_EXPIRY_HOURS * 3600))
        caller_email = caller_user.get("email", "") if caller_user else ""
        db.execute(
            "INSERT INTO invitations (token,email,name,role,agent_name,invited_by,expires_at) VALUES (?,?,?,?,?,?,?)",
            (token, body.email, body.name, target_role, target_agent, caller_email, expires),
        )

    base_url = os.getenv("APP_BASE_URL", "")
    if not base_url:
        with get_db() as db2:
            row = db2.execute("SELECT value FROM app_configs WHERE key='base_url'").fetchone()
            base_url = row["value"] if row else "https://{{APP_HOSTNAME}}"
    invite_link = f"{base_url}?invite={token}"

    return {
        "status": "invited", "email": body.email, "role": target_role,
        "agent_name": target_agent, "invite_link": invite_link,
    }


@router.get("/users/invitations", summary="List pending invitations")
async def list_invitations(request: Request):
    with get_db() as db:
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        rows = db.execute(
            "SELECT id,email,name,role,agent_name,invited_by,created_at,expires_at,accepted FROM invitations ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
        return [
            {**dict(r), "expired": r["expires_at"] < now and not r["accepted"]}
            for r in rows
        ]


@router.delete("/users/invitations/{invite_id}", summary="Revoke a pending invitation")
async def revoke_invitation(request: Request, invite_id: int):
    with get_db() as db:
        row = db.execute("SELECT * FROM invitations WHERE id=? AND accepted=0", (invite_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Invitation not found or already accepted")
        db.execute("DELETE FROM invitations WHERE id=?", (invite_id,))
        return {"status": "revoked"}


@router.patch("/users/{user_id}/role", summary="Add/remove/set user role")
async def update_user_role(request: Request, user_id: int, body: RoleUpdate):
    caller_user = getattr(request.state, "user", None)
    caller_roles = get_user_roles_from_request(request)

    with get_db() as db:
        target = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        if target["email"] == caller_user.get("email"):
            return rbac_error(
                "SELF_ROLE_CHANGE", 400,
                "You cannot change your own role.",
                hint="Ask another admin to change your role.",
            )

        is_super = check_permission(caller_roles, "users.change_any_role")

        if body.action == "add":
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name, granted_by) VALUES (?, ?, ?, ?)",
                (user_id, body.role, body.agent_name, caller_user.get("id")),
            )
            display_role = db.execute("SELECT role FROM users WHERE id=?", (user_id,)).fetchone()
            new_roles = get_user_roles(db, user_id)
            return {"status": "role_added", "user_id": user_id, "roles": new_roles}

        elif body.action == "remove":
            db.execute(
                "DELETE FROM user_roles WHERE user_id=? AND role=? AND (agent_name=? OR (agent_name IS NULL AND ? IS NULL))",
                (user_id, body.role, body.agent_name, body.agent_name),
            )
            new_roles = get_user_roles(db, user_id)
            return {"status": "role_removed", "user_id": user_id, "roles": new_roles}

        else:
            db.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
            db.execute(
                "INSERT INTO user_roles (user_id, role, agent_name, granted_by) VALUES (?, ?, ?, ?)",
                (user_id, body.role, body.agent_name, caller_user.get("id")),
            )
            db.execute("UPDATE users SET role=? WHERE id=?", (body.role, user_id))
            new_roles = get_user_roles(db, user_id)
            return {"status": "role_set", "user_id": user_id, "roles": new_roles}


@router.delete("/users/{user_id}", summary="Delete user")
async def delete_user(request: Request, user_id: int):
    caller_user = getattr(request.state, "user", None)
    with get_db() as db:
        target = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "User not found")
        if target["email"] == caller_user.get("email"):
            return rbac_error(
                "SELF_DELETE", 400,
                "You cannot delete your own account.",
                hint="Ask another Super Admin to delete your account.",
            )
        db.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
        db.execute("DELETE FROM users WHERE id=?", (user_id,))
        return {"status": "deleted", "user_id": user_id}


# ── OAuth Config (superadmin) ──

@router.get("/oauth/configs", summary="List OAuth configurations")
async def list_oauth_configs(request: Request):
    with get_db() as db:
        rows = db.execute("SELECT * FROM oauth_configs ORDER BY provider").fetchall()
        return [OAuthConfigResponse(
            provider=r["provider"], client_id=r["client_id"],
            client_secret_set=bool(r["client_secret"]),
            tenant_id=r["tenant_id"] or "", enabled=bool(r["enabled"]),
            redirect_uri=r["redirect_uri"] or "",
        ) for r in rows]


@router.post("/oauth/configs", summary="Save OAuth provider config")
async def save_oauth_config(request: Request, body: OAuthConfigRequest):
    with get_db() as db:
        existing = db.execute("SELECT * FROM oauth_configs WHERE provider=?", (body.provider,)).fetchone()
        if existing:
            sets = ["client_id=?", "enabled=?", "redirect_uri=?", "tenant_id=?", "updated_at=CURRENT_TIMESTAMP"]
            params = [body.client_id, int(body.enabled), body.redirect_uri, body.tenant_id]
            if body.client_secret and body.client_secret != "********":
                sets.append("client_secret=?")
                params.append(body.client_secret)
            params.append(body.provider)
            db.execute(f"UPDATE oauth_configs SET {', '.join(sets)} WHERE provider=?", params)
        else:
            db.execute(
                "INSERT INTO oauth_configs (provider,client_id,client_secret,tenant_id,enabled,redirect_uri) VALUES (?,?,?,?,?,?)",
                (body.provider, body.client_id, body.client_secret, body.tenant_id, int(body.enabled), body.redirect_uri),
            )
        return {"status": "saved", "provider": body.provider}


# ── SMTP Config (superadmin) ──

@router.get("/smtp/config", summary="Get SMTP configuration")
async def get_smtp_config(request: Request):
    cfg = _get_smtp_config()
    if not cfg:
        return SmtpConfigResponse(host="", port=587, username="", password_set=False, from_address="", use_tls=True)
    return SmtpConfigResponse(
        host=cfg["host"], port=cfg["port"], username=cfg["username"],
        password_set=bool(cfg.get("password")), from_address=cfg.get("from_address", ""),
        use_tls=cfg.get("use_tls", True),
    )


@router.post("/smtp/config", summary="Save SMTP configuration")
async def save_smtp_config(request: Request, body: SmtpConfigRequest):
    cfg = {
        "host": body.host, "port": body.port, "username": body.username,
        "from_address": body.from_address or body.username, "use_tls": body.use_tls,
    }
    if body.password:
        cfg["password"] = body.password
    else:
        existing = _get_smtp_config()
        if existing:
            cfg["password"] = existing.get("password", "")

    with get_db() as db:
        db.execute(
            "INSERT INTO app_configs (key, value) VALUES ('smtp', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(cfg),),
        )

    if body.from_address or body.username:
        with get_db() as db:
            db.execute(
                "INSERT INTO app_configs (key, value) VALUES ('base_url', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (os.getenv("APP_BASE_URL", "https://{{APP_HOSTNAME}}"),),
            )

    return {"status": "saved"}


@router.post("/smtp/test", summary="Send a test email")
async def test_smtp(request: Request):
    caller_user = getattr(request.state, "user", None)
    cfg = _get_smtp_config()
    if not cfg:
        raise HTTPException(400, "SMTP not configured")

    msg = MIMEText(f"SMTP test from Agentic Alert Dashboard at {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")
    msg["Subject"] = "Agentic Alert Dashboard - SMTP Test"
    msg["From"] = cfg.get("from_address") or cfg["username"]
    msg["To"] = caller_user.get("email", "")

    try:
        if cfg["use_tls"]:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=10)
            server.starttls()
        else:
            server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=10)
        if cfg["username"] and cfg.get("password"):
            server.login(cfg["username"], cfg["password"])
        server.sendmail(msg["From"], [caller_user.get("email", "")], msg.as_string())
        server.quit()
        return {"status": "sent", "to": caller_user.get("email", "")}
    except Exception as e:
        raise HTTPException(500, f"SMTP test failed: {str(e)}")
