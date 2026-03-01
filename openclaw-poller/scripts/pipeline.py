"""
SRE Dashboard — OpenClaw Agent Pipeline

Replaces the LangGraph poller. Connects to an OpenClaw gateway to classify
and resolve Kubernetes alerts, then pushes results to the dashboard API.

Flow per alert:
  1. Runbook lookup (dashboard API — deterministic cache)
     -> hit  → hydrate template → push
     -> miss → 2
  2. Classify (OpenClaw agent) → pick resolver
  3. Recall  (OpenClaw memory) → fetch past patterns for this alert type
  4. Resolve (OpenClaw agent + memory context) → generate remediation
  5. Remember (OpenClaw memory) → store what was learned
  6. Templatize & save runbook (dashboard API)
  7. Push processed alert

Memory strategy:
  - READ  on every cache miss  → enrich resolver with past patterns
  - WRITE on every LLM resolve → store alert + root cause + resolution
  - WRITE end of run           → store run summary (alert counts, patterns)
  - Memory session per agent   → sre and qa build separate knowledge bases

Observability:
  - CostTracker records token usage + USD per run
  - CallbackHandler logs every agent execution start/end
  - RunMetrics tracks cache hits, LLM calls, memory reads/writes
"""

import os
import json
import ssl
import time
import base64
import asyncio
import requests
from datetime import datetime, timezone
from dataclasses import dataclass, field

from openclaw_sdk import OpenClawClient
from openclaw_sdk.tracking.cost import CostTracker
from openclaw_sdk.callbacks.handler import CallbackHandler
from openclaw_sdk.core.types import ExecutionResult

# ── Config ──────────────────────────────────────────────────────────────────

AM_URL       = os.getenv("ALERTMANAGER_URL")
AM_USER      = os.getenv("AM_USERNAME", "openwebui-reader")
AM_PASS      = os.getenv("AM_PASSWORD")
DASH_URL     = os.getenv("DASHBOARD_URL",
                          "http://alert-api.open-webui.svc.cluster.local:8000")
AGENT_CONFIG = json.loads(os.getenv("AGENT_CONFIG", "{}"))
CLASSIFIER   = os.getenv("CLASSIFIER_AGENT", "classify")
COST_TRACK   = os.getenv("COST_TRACKING", "true").lower() == "true"

# Gateway connection (WebSocket — required for memory)
GATEWAY_URL   = os.getenv("OPENCLAW_GATEWAY_URL",
                           "ws://openclaw-poller-openclaw-poller-gateway:18789")
GATEWAY_TOKEN = os.getenv("OPENCLAW_AUTH_TOKEN", "")

# Azure OpenAI creds (passed through gateway config, not used directly)
AZURE_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_API_KEY  = os.getenv("AZURE_API_KEY", "")

RESOLVER_NAMES = [n for n in AGENT_CONFIG if n != CLASSIFIER]

TEMPLATIZE_KEYS = ["namespace", "pod", "node", "container", "job_name"]

# ── HTTP helpers ────────────────────────────────────────────────────────────

session = requests.Session()
session.verify = False


def basic_auth_header():
    cred = base64.b64encode(f"{AM_USER}:{AM_PASS}".encode()).decode()
    return {"Authorization": f"Basic {cred}"}


def dash_get(path):
    r = session.get(f"{DASH_URL}{path}", timeout=30)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()


def dash_post(path, data):
    r = session.post(f"{DASH_URL}{path}", json=data, timeout=30)
    r.raise_for_status()
    return r.json()

# ── Alert parsing ───────────────────────────────────────────────────────────

def parse_alert(a: dict) -> dict:
    lb = a.get("labels", {})
    an = a.get("annotations", {})
    ns = lb.get("namespace", "") or ""
    if not ns or ns == "-":
        ns = "cluster-wide"
    return {
        "fingerprint": a.get("fingerprint", ""),
        "alertname":   lb.get("alertname", "unknown"),
        "namespace":   ns,
        "pod":         lb.get("pod", lb.get("job_name", "-")),
        "severity":    lb.get("severity", "warning"),
        "description": an.get("description", an.get("summary", ""))[:500],
        "cluster":     lb.get("cluster", lb.get("environment", "")),
        "team":        lb.get("team", "").lstrip("@"),
        "labels":      lb,
    }

# ── Template helpers ────────────────────────────────────────────────────────

def hydrate_template(template: str, labels: dict) -> str:
    for k in TEMPLATIZE_KEYS:
        template = template.replace("{" + k + "}", labels.get(k, "-"))
    return template


def templatize(resolution: str, labels: dict) -> str:
    template = resolution
    for k in TEMPLATIZE_KEYS:
        v = labels.get(k, "")
        if v and len(v) > 2:
            template = template.replace(v, "{" + k + "}")
    return template

# ── Memory helpers ──────────────────────────────────────────────────────────

MEMORY_SESSION = "alert-memory"


async def recall_patterns(client, agent_name: str, alertname: str,
                          namespace: str) -> str:
    """Ask OpenClaw memory for past patterns related to this alert.

    Uses a dedicated memory-recall agent session so the resolver's own
    session stays clean.  Returns a context string (may be empty).
    """
    recall_agent = client.get_agent(
        agent_name, session_name=f"{MEMORY_SESSION}-{agent_name}"
    )
    query = (
        f"What do you remember about past occurrences of the alert "
        f"'{alertname}' in namespace '{namespace}'? "
        f"Include root causes, resolution patterns, and any recurring issues. "
        f"If you have no relevant memories, reply with 'No prior context.'"
    )
    try:
        result = await recall_agent.execute(query)
        content = (result.content or "").strip()
        if content and "no prior context" not in content.lower():
            print(f"  [memory] Recalled {len(content)} chars for "
                  f"{alertname}/{namespace}")
            return content
    except Exception:
        pass
    return ""


async def remember_resolution(client, agent_name: str, alert: dict,
                               resolution: str):
    """Store what was learned from this alert resolution into OpenClaw memory.

    Written to the agent's memory session so it builds knowledge over time.
    """
    mem_agent = client.get_agent(
        agent_name, session_name=f"{MEMORY_SESSION}-{agent_name}"
    )
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    entry = (
        f"Remember this alert resolution for future reference:\n\n"
        f"**Date:** {now}\n"
        f"**Alert:** {alert['alertname']}\n"
        f"**Severity:** {alert['severity']}\n"
        f"**Namespace:** {alert['namespace']}\n"
        f"**Resource:** {alert['pod']}\n"
        f"**Description:** {alert['description'][:200]}\n\n"
        f"**Resolution applied:**\n{resolution[:500]}\n\n"
        f"Store this as a pattern: when '{alert['alertname']}' fires in "
        f"namespace '{alert['namespace']}', the likely root cause and "
        f"remediation is described above."
    )
    try:
        await mem_agent.execute(entry)
        print(f"  [memory] Stored pattern for {alert['alertname']}/"
              f"{alert['namespace']}")
    except Exception:
        pass


async def remember_run_summary(client, run_stats: dict):
    """Write an end-of-run summary into each resolver's memory.

    Helps agents notice trends like 'monitoring namespace has had 5 alerts
    every run for the past 3 days'.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = (
        f"Pipeline run summary — {now}\n\n"
        f"Total alerts: {run_stats['total']}\n"
        f"Cache hits: {run_stats['cache_hits']}\n"
        f"LLM resolutions: {run_stats['llm_calls']}\n"
    )
    if run_stats.get("by_namespace"):
        summary += "\nAlerts by namespace:\n"
        for ns, count in sorted(run_stats["by_namespace"].items(),
                                key=lambda x: -x[1]):
            summary += f"  - {ns}: {count}\n"
    if run_stats.get("by_alertname"):
        summary += "\nAlerts by type:\n"
        for name, count in sorted(run_stats["by_alertname"].items(),
                                  key=lambda x: -x[1]):
            summary += f"  - {name}: {count}\n"

    summary += (
        "\nRemember this run. Note any trends: are the same namespaces or "
        "alert types recurring? Are counts increasing or decreasing?"
    )

    for resolver in RESOLVER_NAMES:
        mem_agent = client.get_agent(
            resolver, session_name=f"{MEMORY_SESSION}-{resolver}"
        )
        try:
            await mem_agent.execute(summary)
            print(f"  [memory] Run summary stored for agent '{resolver}'")
        except Exception:
            pass

# ── Observability ───────────────────────────────────────────────────────────

@dataclass
class RunMetrics:
    total_alerts: int = 0
    pushed: int = 0
    cache_hits: int = 0
    llm_calls: int = 0
    llm_tokens_in: int = 0
    llm_tokens_out: int = 0
    memory_reads: int = 0
    memory_writes: int = 0
    errors: list = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    by_namespace: dict = field(default_factory=dict)
    by_alertname: dict = field(default_factory=dict)

    def record_alert(self, alert: dict):
        ns = alert.get("namespace", "unknown")
        name = alert.get("alertname", "unknown")
        self.by_namespace[ns] = self.by_namespace.get(ns, 0) + 1
        self.by_alertname[name] = self.by_alertname.get(name, 0) + 1

    def summary(self) -> str:
        elapsed = time.time() - self.start_time
        lines = [
            f"{'='*60}",
            f"  OpenClaw Pipeline Run Summary",
            f"{'='*60}",
            f"  Alerts processed : {self.total_alerts}",
            f"  Pushed to API    : {self.pushed}",
            f"  Runbook cache hit: {self.cache_hits}",
            f"  LLM invocations  : {self.llm_calls}",
            f"  Memory reads     : {self.memory_reads}",
            f"  Memory writes    : {self.memory_writes}",
            f"  Errors           : {len(self.errors)}",
            f"  Elapsed          : {elapsed:.1f}s",
        ]
        if self.by_namespace:
            lines.append(f"  Top namespaces   : " + ", ".join(
                f"{ns}({c})" for ns, c in sorted(
                    self.by_namespace.items(), key=lambda x: -x[1])[:5]))
        lines.append(f"{'='*60}")
        if self.errors:
            lines.append("  Errors:")
            for e in self.errors[:5]:
                lines.append(f"    - {e}")
        return "\n".join(lines)


class PipelineCallback(CallbackHandler):
    def __init__(self, metrics: RunMetrics):
        self.metrics = metrics

    async def on_execution_start(self, agent_id: str, query: str) -> None:
        preview = query[:80].replace("\n", " ")
        print(f"  [openclaw] {agent_id} <- {preview}...")

    async def on_execution_end(self, agent_id: str,
                               result: ExecutionResult) -> None:
        self.metrics.llm_calls += 1
        status = "OK" if result.success else "FAIL"
        latency = result.latency_ms or 0
        chars = len(result.content) if result.content else 0
        print(f"  [openclaw] {agent_id} -> {status} "
              f"({chars} chars, {latency}ms)")

# ── Core pipeline logic ────────────────────────────────────────────────────

async def process_alert(client, alert: dict, run_cache: dict,
                        metrics: RunMetrics, cost_tracker):
    alertname = alert["alertname"]
    labels = alert["labels"]
    metrics.record_alert(alert)

    # ── 1. In-run cache ──
    if alertname in run_cache:
        cached = run_cache[alertname]
        resolution = hydrate_template(cached["template"], labels)
        payload = {k: alert[k] for k in alert if k != "labels"}
        payload.update(resolution=resolution, source="from-memory",
                       agent=cached["agent"])
        dash_post("/api/alerts", payload)
        metrics.cache_hits += 1
        metrics.pushed += 1
        print(f"  [cache] {alertname}: IN-RUN CACHE HIT")
        return

    # ── 2. Runbook lookup (dashboard API) ──
    runbook = dash_get(f"/api/runbook/{alertname}")
    if runbook and runbook.get("template"):
        resolution = hydrate_template(runbook["template"], labels)
        agent_name = runbook.get("agent", RESOLVER_NAMES[0])
        payload = {k: alert[k] for k in alert if k != "labels"}
        payload.update(resolution=resolution, source="from-memory",
                       agent=agent_name)
        dash_post("/api/alerts", payload)
        run_cache[alertname] = {"template": runbook["template"],
                                "agent": agent_name}
        metrics.cache_hits += 1
        metrics.pushed += 1
        print(f"  [lookup] {alertname}: RUNBOOK HIT (agent={agent_name})")
        return

    print(f"  [lookup] {alertname}: NO RUNBOOK -> LLM pipeline")

    # ── 3. Classify ──
    classify_query = (
        f"Alert: {alertname}\n"
        f"Namespace: {alert['namespace']}\n"
        f"Resource: {alert['pod']}\n"
        f"Severity: {alert['severity']}\n"
        f"Description: {alert['description']}"
    )
    classifier = client.get_agent(CLASSIFIER, session_name="pipeline")
    classify_result = await classifier.execute(classify_query)
    if cost_tracker:
        cost_tracker.record(classify_result)

    answer = (classify_result.content or "").strip().upper()
    matched = None
    for r in RESOLVER_NAMES:
        if r.upper() in answer:
            matched = r
            break
    if not matched:
        matched = RESOLVER_NAMES[0]
    print(f"  [classify] {alertname} -> {matched} (LLM said: {answer})")

    # ── 4. Recall past patterns from OpenClaw memory ──
    memory_context = await recall_patterns(
        client, matched, alertname, alert["namespace"]
    )
    metrics.memory_reads += 1

    # ── 5. Resolve (LLM + memory context) ──
    resolve_query = (
        f"Analyze this Kubernetes alert and provide step-by-step "
        f"diagnosis and remediation:\n\n"
        f"**Alert:** {alertname}\n"
        f"**Severity:** {alert['severity'].upper()}\n"
        f"**Namespace:** {alert['namespace']}\n"
        f"**Resource:** {alert['pod']}\n"
        f"**Cluster:** {alert['cluster']}\n"
        f"**Description:** {alert['description']}"
    )
    if memory_context:
        resolve_query += (
            f"\n\n---\n"
            f"**Context from past incidents:**\n{memory_context}\n"
            f"---\n"
            f"Use this context to inform your diagnosis. Note if the root "
            f"cause matches a previous pattern or if this is a new issue."
        )

    resolver = client.get_agent(matched, session_name="pipeline")
    resolve_result = await resolver.execute(resolve_query)
    if cost_tracker:
        cost_tracker.record(resolve_result)

    resolution = resolve_result.content or ""
    print(f"  [{matched}] Got {len(resolution)} chars"
          f"{' (memory-enriched)' if memory_context else ''}")

    # ── 6. Remember this resolution in OpenClaw memory ──
    await remember_resolution(client, matched, alert, resolution)
    metrics.memory_writes += 1

    # ── 7. Templatize & save runbook (dashboard API) ──
    template = templatize(resolution, labels)
    try:
        dash_post(f"/api/runbook/{alertname}",
                  {"template": template, "agent": matched})
        print(f"  [templatize] Saved runbook for {alertname} "
              f"(agent={matched})")
    except Exception as e:
        metrics.errors.append(f"runbook save {alertname}: {e}")
        print(f"  [templatize] Failed to save: {e}")

    # ── 8. Push alert ──
    payload = {k: alert[k] for k in alert if k != "labels"}
    payload.update(resolution=resolution, source="llm", agent=matched)
    dash_post("/api/alerts", payload)
    metrics.pushed += 1

    run_cache[alertname] = {"template": template, "agent": matched}

# ── Main ────────────────────────────────────────────────────────────────────

async def main():
    metrics = RunMetrics()
    cost_tracker = CostTracker() if COST_TRACK else None
    callback = PipelineCallback(metrics)

    print(f"[pipeline] OpenClaw mode: Gateway WebSocket (memory enabled)")
    print(f"[pipeline] Gateway URL: {GATEWAY_URL}")
    print(f"[pipeline] Classifier: {CLASSIFIER}, "
          f"Resolvers: {RESOLVER_NAMES}")
    print(f"[pipeline] Memory session: {MEMORY_SESSION}")

    # ── Fetch alerts from Alertmanager ──
    print("[pipeline] Fetching alerts from Alertmanager...")
    resp = session.get(AM_URL, headers=basic_auth_header(), timeout=30)
    resp.raise_for_status()
    raw_alerts = resp.json()

    firing = [
        a for a in raw_alerts
        if a.get("status", {}).get("state") == "active"
        and a.get("labels", {}).get("alertname") != "Watchdog"
    ]
    metrics.total_alerts = len(firing)
    print(f"[pipeline] {len(firing)} active alerts")

    if not firing:
        print("[pipeline] No active alerts. Exiting.")
        return

    # ── Connect to OpenClaw gateway (WebSocket — enables memory) ──
    connect_kwargs = {
        "gateway_ws_url": GATEWAY_URL,
        "callbacks": [callback],
    }
    if GATEWAY_TOKEN:
        connect_kwargs["auth_token"] = GATEWAY_TOKEN

    client = await OpenClawClient.connect(**connect_kwargs)
    if True:
        run_cache: dict[str, dict] = {}

        for a in firing:
            parsed = parse_alert(a)
            try:
                await process_alert(client, parsed, run_cache,
                                    metrics, cost_tracker)
            except Exception as e:
                metrics.errors.append(f"{parsed['alertname']}: {e}")
                print(f"  [ERROR] {parsed['alertname']}: {e}")

        # ── End-of-run: store run summary in memory ──
        await remember_run_summary(client, {
            "total": metrics.total_alerts,
            "cache_hits": metrics.cache_hits,
            "llm_calls": metrics.llm_calls,
            "by_namespace": metrics.by_namespace,
            "by_alertname": metrics.by_alertname,
        })
        metrics.memory_writes += 1

    # ── Print summary ──
    print(metrics.summary())
    if cost_tracker:
        try:
            print(f"\n  Cost summary:\n{cost_tracker.report()}")
        except AttributeError:
            print("  (cost tracker report unavailable)")

    if metrics.errors:
        print(f"\n[pipeline] Completed with {len(metrics.errors)} error(s)")
    else:
        print(f"\n[pipeline] Done. Pushed {metrics.pushed} alerts "
              f"via OpenClaw.")


if __name__ == "__main__":
    asyncio.run(main())
