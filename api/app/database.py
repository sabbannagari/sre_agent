import os
import sqlite3
from contextlib import contextmanager

DB_PATH = os.getenv("DB_PATH", "/data/alerts.db")


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)

    db.executescript("""
        CREATE TABLE IF NOT EXISTS runbooks (
            alertname TEXT PRIMARY KEY,
            template TEXT NOT NULL,
            resolved_count INTEGER DEFAULT 0,
            last_used TEXT,
            source TEXT DEFAULT 'llm',
            agent TEXT DEFAULT 'SREAgent',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS processed_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT,
            alertname TEXT,
            namespace TEXT,
            pod TEXT,
            severity TEXT,
            description TEXT,
            resolution TEXT,
            source TEXT,
            agent TEXT,
            cluster TEXT DEFAULT '',
            team TEXT DEFAULT '',
            status TEXT DEFAULT 'open',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            resolved_at TEXT
        );

        CREATE TABLE IF NOT EXISTS fingerprints (
            fingerprint TEXT PRIMARY KEY,
            alertname TEXT
        );

        CREATE TABLE IF NOT EXISTS agent_configs (
            agent_name TEXT PRIMARY KEY,
            prompt TEXT NOT NULL DEFAULT '',
            provider TEXT NOT NULL DEFAULT 'azure',
            model TEXT NOT NULL DEFAULT '',
            endpoint_url TEXT DEFAULT '',
            api_key TEXT DEFAULT '',
            api_version TEXT DEFAULT '2025-01-01-preview',
            temperature REAL DEFAULT 0.3,
            max_tokens INTEGER DEFAULT 4000,
            is_classifier INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL DEFAULT '',
            password_hash TEXT DEFAULT '',
            salt TEXT DEFAULT '',
            role TEXT NOT NULL DEFAULT 'reader',
            provider TEXT DEFAULT 'local',
            provider_id TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT
        );

        CREATE TABLE IF NOT EXISTS oauth_configs (
            provider TEXT PRIMARY KEY,
            client_id TEXT NOT NULL DEFAULT '',
            client_secret TEXT NOT NULL DEFAULT '',
            tenant_id TEXT DEFAULT '',
            enabled INTEGER DEFAULT 0,
            redirect_uri TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            name TEXT DEFAULT '',
            role TEXT NOT NULL DEFAULT 'reader',
            invited_by TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL,
            accepted INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS app_configs (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS user_roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            agent_name TEXT,
            granted_by INTEGER,
            granted_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, role, agent_name)
        );

        CREATE TABLE IF NOT EXISTS environments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            agent_name TEXT NOT NULL,
            kube_context TEXT DEFAULT '',
            namespace TEXT DEFAULT '',
            alertmanager_url TEXT DEFAULT '',
            service_account TEXT DEFAULT '',
            approval_mode TEXT DEFAULT 'manual-approve',
            created_by INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS environment_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            display_name TEXT NOT NULL,
            agent_name TEXT NOT NULL,
            created_by INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(name, agent_name)
        );

        CREATE TABLE IF NOT EXISTS environment_group_members (
            group_id INTEGER NOT NULL,
            environment_id INTEGER NOT NULL,
            display_order INTEGER DEFAULT 0,
            PRIMARY KEY(group_id, environment_id)
        );

        CREATE TABLE IF NOT EXISTS promotions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL,
            environment_id INTEGER NOT NULL,
            initiated_by INTEGER,
            status TEXT DEFAULT 'pending',
            execution_log TEXT DEFAULT '',
            started_at TEXT,
            completed_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
    """)

    for stmt in [
        "ALTER TABLE runbooks ADD COLUMN source TEXT DEFAULT 'llm'",
        "ALTER TABLE runbooks ADD COLUMN agent TEXT DEFAULT 'SREAgent'",
        "ALTER TABLE processed_alerts ADD COLUMN cluster TEXT DEFAULT ''",
        "ALTER TABLE processed_alerts ADD COLUMN team TEXT DEFAULT ''",
        "ALTER TABLE invitations ADD COLUMN agent_name TEXT",
        "ALTER TABLE invitations ADD COLUMN invited_role TEXT DEFAULT 'reader'",
        "ALTER TABLE environment_groups ADD COLUMN display_order INTEGER DEFAULT 0",
        "ALTER TABLE promotions ADD COLUMN group_id INTEGER",
        "ALTER TABLE environments ADD COLUMN mcp_server_url TEXT DEFAULT ''",
        "ALTER TABLE runbooks ADD COLUMN auto_execute INTEGER DEFAULT 0",
    ]:
        try:
            db.execute(stmt)
        except Exception:
            pass

    _migrate_v1_roles(db)

    db.executescript("""
        CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON processed_alerts(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_alerts_status ON processed_alerts(status);
        CREATE INDEX IF NOT EXISTS idx_alerts_alertname ON processed_alerts(alertname);
        CREATE INDEX IF NOT EXISTS idx_alerts_run ON processed_alerts(substr(created_at, 1, 16) DESC);
        CREATE INDEX IF NOT EXISTS idx_user_roles_user ON user_roles(user_id);
        CREATE INDEX IF NOT EXISTS idx_user_roles_agent ON user_roles(agent_name);
    """)

    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA cache_size=-8000")
    db.execute("PRAGMA synchronous=NORMAL")
    db.commit()
    db.close()


def _migrate_v1_roles(db):
    """Migrate v1 single-role users to v2 user_roles table (idempotent)."""
    existing = db.execute("SELECT COUNT(*) as c FROM user_roles").fetchone()
    if existing and existing[0] > 0:
        return

    users = db.execute("SELECT id, role FROM users WHERE role IS NOT NULL AND role != ''").fetchall()
    if not users:
        return

    agents = db.execute(
        "SELECT DISTINCT agent FROM processed_alerts WHERE agent IS NOT NULL AND agent != ''"
    ).fetchall()
    agent_names = [r[0] for r in agents] or ["SREAgent", "QAAutomationAgent"]

    for user in users:
        uid, old_role = user[0], user[1]
        if old_role == "superadmin":
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'super_admin', NULL)",
                (uid,),
            )
        elif old_role == "admin":
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'system_reader', NULL)",
                (uid,),
            )
            for agent in agent_names:
                db.execute(
                    "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'admin', ?)",
                    (uid, agent),
                )
        elif old_role == "writer":
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'system_reader', NULL)",
                (uid,),
            )
            for agent in agent_names:
                db.execute(
                    "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'writer', ?)",
                    (uid, agent),
                )
        else:
            db.execute(
                "INSERT OR IGNORE INTO user_roles (user_id, role, agent_name) VALUES (?, 'system_reader', NULL)",
                (uid,),
            )


def get_user_roles(db, user_id: int) -> list[dict]:
    """Fetch all role assignments for a user."""
    rows = db.execute(
        "SELECT role, agent_name FROM user_roles WHERE user_id = ?", (user_id,)
    ).fetchall()
    return [{"role": r["role"], "agent": r["agent_name"]} for r in rows]


@contextmanager
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA cache_size=-8000")
    try:
        yield db
        db.commit()
    finally:
        db.close()
