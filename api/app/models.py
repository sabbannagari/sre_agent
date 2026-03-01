"""Pydantic models for request/response schemas — drives Swagger auto-generation."""

from pydantic import BaseModel, Field
from typing import Optional, List
from enum import Enum


# ── Enums ──

class UserRole(str, Enum):
    super_admin = "super_admin"
    system_reader = "system_reader"
    admin = "admin"
    writer = "writer"
    reader = "reader"


class OAuthProvider(str, Enum):
    google = "google"
    microsoft = "microsoft"


class LLMProvider(str, Enum):
    azure = "azure"
    openai = "openai"
    ollama = "ollama"


# ── Auth ──

class LoginRequest(BaseModel):
    email: str = Field(..., example="admin@example.com")
    password: str = Field(..., example="secret")


class SetupRequest(BaseModel):
    email: str = Field(..., example="admin@example.com")
    password: str = Field(..., min_length=6)
    name: str = Field("", example="Super Admin")


class InviteRequest(BaseModel):
    email: str = Field(..., example="user@example.com")
    name: str = ""
    role: UserRole = UserRole.reader
    agent_name: Optional[str] = Field(None, description="Agent to assign the role to (None for system roles)")


class InviteAcceptRequest(BaseModel):
    token: str = Field(..., description="Invitation token from the email link")
    password: str = Field(..., min_length=6)
    name: str = Field("", description="Override display name (optional)")


class RoleUpdate(BaseModel):
    role: UserRole
    agent_name: Optional[str] = Field(None, description="Agent to assign the role to")
    action: str = Field("set", description="'add', 'remove', or 'set'")


# ── SMTP Config ──

class SmtpConfigRequest(BaseModel):
    host: str = Field(..., example="smtp.gmail.com")
    port: int = Field(587, example=587)
    username: str = Field(..., example="alerts@company.com")
    password: str = Field("", description="SMTP password or app-specific password")
    from_address: str = Field("", example="Agentic Alerts <alerts@company.com>")
    use_tls: bool = True


class SmtpConfigResponse(BaseModel):
    host: str
    port: int
    username: str
    password_set: bool
    from_address: str
    use_tls: bool


class RoleAssignment(BaseModel):
    role: str
    agent: Optional[str] = None


class UserResponse(BaseModel):
    id: int
    email: str
    name: str
    role: str
    roles: List[RoleAssignment] = []
    provider: str
    created_at: Optional[str] = None
    last_login: Optional[str] = None


class AuthMeResponse(BaseModel):
    id: int
    email: str
    name: str
    role: str
    roles: List[RoleAssignment] = []
    provider: str
    ui: dict = {}


class AuthProvidersResponse(BaseModel):
    google: bool = False
    microsoft: bool = False
    local: bool = True
    setup_required: bool = False


# ── OAuth Config ──

class OAuthConfigRequest(BaseModel):
    provider: str = Field(..., example="google")
    client_id: str = Field(..., example="xxxx.apps.googleusercontent.com")
    client_secret: str = Field(..., example="GOCSPX-xxx")
    tenant_id: str = Field("", description="Microsoft Entra tenant ID (microsoft only)")
    enabled: bool = True
    redirect_uri: str = Field("", example="https://alerts.agentic.security/api/auth/google/callback")


class OAuthConfigResponse(BaseModel):
    provider: str
    client_id: str
    client_secret_set: bool
    tenant_id: str
    enabled: bool
    redirect_uri: str


# ── Alerts ──

class AlertCreate(BaseModel):
    fingerprint: str = ""
    alertname: str = Field("", example="KubePodCrashLooping")
    namespace: str = ""
    pod: str = ""
    severity: str = Field("", example="critical")
    description: str = ""
    resolution: str = ""
    source: str = ""
    agent: str = ""
    cluster: str = ""
    team: str = ""


class AlertUpdate(BaseModel):
    resolution: Optional[str] = None
    status: Optional[str] = None
    touch: Optional[bool] = None


class ResolveRequest(BaseModel):
    resolution: str = ""


class AlertResponse(BaseModel):
    id: int
    fingerprint: str
    alertname: str
    namespace: str
    pod: str
    severity: str
    description: str
    resolution: str
    source: str
    agent: str
    cluster: str
    team: str
    status: str
    created_at: Optional[str] = None
    resolved_at: Optional[str] = None


# ── Runbooks ──

class RunbookSave(BaseModel):
    template: str = Field(..., description="Runbook template text (markdown)")
    source: str = "llm"
    agent: str = "SREAgent"


class RunbookUpdate(BaseModel):
    template: Optional[str] = None
    auto_execute: Optional[int] = Field(None, ge=0, le=1, description="1=auto-execute on matching environments")


class RunbookResponse(BaseModel):
    alertname: str
    template: str
    resolved_count: int
    source: str
    agent: Optional[str] = None
    auto_execute: int = 0
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


# ── Agent Configs ──

class AgentConfigSave(BaseModel):
    agent_name: str = Field(..., example="sre")
    prompt: str = ""
    provider: LLMProvider = LLMProvider.azure
    model: str = Field("", example="gpt-4o-mini")
    endpoint_url: str = ""
    api_key: str = ""
    api_version: str = "2025-01-01-preview"
    temperature: float = Field(0.3, ge=0, le=2)
    max_tokens: int = Field(4000, ge=1)
    is_classifier: int = Field(0, ge=0, le=1)


class AgentConfigResponse(BaseModel):
    agent_name: str
    prompt: str
    provider: str
    model: str
    endpoint_url: str
    api_key: str
    api_key_set: bool
    api_version: str
    temperature: float
    max_tokens: int
    is_classifier: int
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


# ── Stats ──

class StatsResponse(BaseModel):
    total: int = 0
    open: int = 0
    resolved: int = 0
    from_memory: int = 0
    runbooks: int = 0
    rb_llm: int = 0
    rb_manual: int = 0
    rb_total_resolved: int = 0


# ── Environments ──

class ApprovalMode(str, Enum):
    auto_execute = "auto-execute"
    manual_approve = "manual-approve"


class EnvironmentCreate(BaseModel):
    name: str = Field(..., example="aks-prod")
    display_name: str = Field(..., example="AKS Production")
    agent_name: str = Field(..., example="sre")
    kube_context: str = Field("", example="aks-prod-context")
    namespace: str = Field("", example="default")
    alertmanager_url: str = ""
    service_account: str = ""
    mcp_server_url: str = Field("", example="http://mcp-executor.open-webui.svc:8080")
    approval_mode: ApprovalMode = ApprovalMode.manual_approve


class EnvironmentUpdate(BaseModel):
    display_name: Optional[str] = None
    kube_context: Optional[str] = None
    namespace: Optional[str] = None
    alertmanager_url: Optional[str] = None
    service_account: Optional[str] = None
    mcp_server_url: Optional[str] = None
    approval_mode: Optional[ApprovalMode] = None


class EnvironmentResponse(BaseModel):
    id: int
    name: str
    display_name: str
    agent_name: str
    kube_context: str
    namespace: str
    alertmanager_url: str
    service_account: str
    mcp_server_url: str
    approval_mode: str
    created_by: Optional[int] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


# ── Environment Groups ──

class EnvironmentGroupCreate(BaseModel):
    name: str = Field(..., example="production")
    display_name: str = Field(..., example="Production")
    agent_name: str = Field(..., example="sre")
    display_order: int = Field(0, example=4)


class EnvironmentGroupUpdate(BaseModel):
    display_name: Optional[str] = None
    display_order: Optional[int] = None


class GroupMembersUpdate(BaseModel):
    environment_ids: List[int] = Field(..., description="Ordered list of environment IDs in this group")


class EnvironmentGroupResponse(BaseModel):
    id: int
    name: str
    display_name: str
    agent_name: str
    display_order: int
    environments: List[EnvironmentResponse] = []
    created_by: Optional[int] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


# ── Promotions ──

class PromoteRequest(BaseModel):
    environment_ids: List[int] = Field(default_factory=list, description="Individual environment IDs")
    group_ids: List[int] = Field(default_factory=list, description="Group IDs (all envs in group)")
    execute_immediately: bool = Field(True, description="Auto-execute where approval_mode allows")


class PromotionResponse(BaseModel):
    id: int
    alert_id: int
    environment_id: int
    environment_name: str = ""
    environment_display_name: str = ""
    group_id: Optional[int] = None
    initiated_by: Optional[int] = None
    initiated_by_email: str = ""
    status: str
    execution_log: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    created_at: Optional[str] = None
