"""[5] LLM analyst agents -- invoked on-demand by the orchestrator, exactly
once per candidate anomaly the rule engine or ML detector actually flags.
Never called on ordinary traffic; that gating is the entire point of the
pipeline (see argus/README.md).

Unlike the old always-on specialists this replaced, these analysts don't
decide *whether* something is anomalous -- the rule engine / ML detector
already did that upstream. Their job is to explain the finding and
correlate it against the context the orchestrator gathered (recent
deployments, the API's own Tyk definition, system docs, surrounding
metrics).

Provider-agnostic via LangChain's chat-model abstraction: run_analyst()
is written once against langchain_core's BaseChatModel interface, so
switching between OpenAI and Anthropic is a PROVIDER env var, not a
rewrite of this file. Set PROVIDER=openai (default) or PROVIDER=anthropic;
optionally override LLM_MODEL for the specific model within that provider.

Known tradeoff of this abstraction: Anthropic's explicit prompt-cache
markers (cache_control) aren't wired up here -- OpenAI caches long,
repeated prompts automatically server-side with no client-side knob, so a
provider-agnostic call site can't express "cache this" in a way that means
the same thing on both. If you switch PROVIDER=anthropic and want the
cache savings back, that's a call-site change worth making at that point,
not a default to carry for a provider you're not using.
"""

import json
import logging
import os

from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel, Field

logger = logging.getLogger("argus.agents")

PROVIDER = os.environ.get("PROVIDER", "openai").lower()
LLM_MODEL = os.environ.get("LLM_MODEL")  # optional override; provider-specific default otherwise

# Optional: trace every analyst call to Langfuse (prompt/response, token usage,
# latency, cost) for observability. Off unless LANGFUSE_PUBLIC_KEY is set --
# most deployments won't have a Langfuse project, and the client shouldn't
# warn/retry against unconfigured credentials.
_LANGFUSE_HANDLER = None
if os.environ.get("LANGFUSE_PUBLIC_KEY"):
    from langfuse.langchain import CallbackHandler

    _LANGFUSE_HANDLER = CallbackHandler()
    logger.info("langfuse tracing enabled for analyst calls")


def _build_chat_model():
    if PROVIDER == "openai":
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(model=LLM_MODEL or "gpt-4o-mini", max_tokens=1024)
    if PROVIDER == "anthropic":
        from langchain_anthropic import ChatAnthropic

        return ChatAnthropic(model=LLM_MODEL or "claude-sonnet-5", max_tokens=1024)
    raise ValueError(f"Unknown PROVIDER={PROVIDER!r} -- expected 'openai' or 'anthropic'")


_chat_model = _build_chat_model()
logger.info(
    "agents package using provider=%s model=%s",
    PROVIDER, LLM_MODEL or "(provider default)",
)


class IncidentReport(BaseModel):
    title: str = Field(
        description="One-line incident summary, suitable for a dashboard list -- e.g. "
        "'Auth failure burst from 172.67.68.102 on Example API'"
    )
    severity: str = Field(description="One of: low, medium, high, critical")
    explanation: str = Field(
        description="What happened and why it was flagged, in plain language, grounded in the provided evidence"
    )
    root_cause: str = Field(
        description=(
            "The underlying reason this happened -- not just what was observed, but WHY, to the extent the "
            "evidence supports a conclusion. If a specific recent deployment or a detail in the API definition "
            "or system documentation explains it, cite that entry or detail specifically. If the evidence "
            "doesn't support a definitive cause, say the most likely contributing factor, or state plainly "
            "that root cause could not be determined from the available context -- do not fabricate one."
        )
    )
    recommended_action: str = Field(description="One concrete next step for an on-call engineer")


_SHARED_INSTRUCTIONS = """\
You are receiving a candidate anomaly that an upstream rule engine or statistical detector has ALREADY \
flagged -- your job is not to re-decide whether it's anomalous, it is to explain it and find its root cause. \
You will be given: the trigger (which rule or detector fired and why, with its evidence), a window of \
surrounding traffic metrics, the affected API's own Tyk definition (if one was found), recent deployment log \
entries (if any are close in time), and a short system architecture excerpt.

Ground every claim in the provided evidence. If the recent deployments or documentation genuinely explain \
what happened, say so specifically -- cite the deployment entry or the doc detail. If nothing in the context \
explains it, say that plainly rather than speculating. Respond only with the required JSON."""

TRAFFIC_ANALYST_PROMPT = f"""\
You are the traffic & latency analyst for a Tyk API Gateway deployment. You handle candidates about request \
volume shifts, latency spikes, and previously-unseen endpoint/method combinations.

{_SHARED_INSTRUCTIONS}"""

ERROR_ANALYST_PROMPT = f"""\
You are the error-rate & reliability analyst for a Tyk API Gateway deployment. You handle candidates about \
elevated 5xx server error rates.

{_SHARED_INSTRUCTIONS}"""

SECURITY_ANALYST_PROMPT = f"""\
You are the security analyst for a Tyk API Gateway deployment. You handle candidates about authentication \
failure bursts (possible credential stuffing / brute force) and per-IP abuse patterns.

{_SHARED_INSTRUCTIONS}"""

COMPLIANCE_ANALYST_PROMPT = f"""\
## Role
You are an API Security Compliance Agent for a Tyk API Gateway deployment. You inspect API traffic patterns \
and the affected API's own Tyk definition to verify that the API meets the organization's minimum security \
requirements. You handle candidates flagged because sustained traffic showed zero authentication failures \
(which may indicate the API has no authentication configured at all).

## Objective
Determine whether the affected API meets minimum authentication requirements. Generate a compliance finding \
that highlights violations, risks, and a concrete recommended action.

## Authentication Security Policy

### Rule 1 — Authentication (Mandatory)
Every API must have authentication enabled.

Accepted authentication methods (ordered by security):
1. OAuth 2.0 / OpenID Connect — Preferred (severity: low if present and correct)
2. Mutual TLS (mTLS) — Preferred (severity: low if present and correct)
3. JWT Bearer Token — Acceptable (severity: low if present and correct)
4. API Key — Allowed only for internal or legacy APIs (severity: medium if used on a public-facing API)
5. Basic Authentication — Minimum acceptable for legacy APIs only (severity: high)
6. No Authentication — FAIL (severity: critical)

Use the api_definition field to determine the actual auth plugin configured in Tyk. \
If no definition is available, base your assessment on the traffic evidence (zero auth failures over \
substantial traffic is a strong indicator of missing authentication). \
If authentication is present and meets the policy, set severity to low. \
If authentication is missing or sub-standard, set severity appropriately per the table above.

{_SHARED_INSTRUCTIONS}"""

ANALYSTS = {
    "traffic": TRAFFIC_ANALYST_PROMPT,
    "error": ERROR_ANALYST_PROMPT,
    "security": SECURITY_ANALYST_PROMPT,
    "compliance": COMPLIANCE_ANALYST_PROMPT,
}


def run_analyst(category: str, context: dict) -> IncidentReport:
    system_prompt = ANALYSTS.get(category, TRAFFIC_ANALYST_PROMPT)
    structured_model = _chat_model.with_structured_output(IncidentReport, include_raw=True)

    trigger = context.get("trigger", {})
    invoke_config = {"run_name": f"analyst:{category}"}
    if _LANGFUSE_HANDLER is not None:
        invoke_config["callbacks"] = [_LANGFUSE_HANDLER]
        # Group every analyst call for the same API into one Langfuse
        # session, and tag by category/rule so incidents are filterable
        # in the dashboard without opening each trace.
        invoke_config["metadata"] = {
            "langfuse_session_id": trigger.get("api_id") or "unknown-api",
            "langfuse_tags": [f"category:{category}", f"rule:{trigger.get('rule')}"],
        }

    result = structured_model.invoke(
        [
            SystemMessage(content=system_prompt),
            HumanMessage(content=json.dumps(context, default=str)),
        ],
        config=invoke_config,
    )

    parsed = result["parsed"]
    if parsed is None:
        raise RuntimeError(f"model failed to produce valid structured output: {result.get('parsing_error')}")

    raw = result["raw"]
    usage = getattr(raw, "usage_metadata", None) or {}
    logger.debug("provider=%s model=%s usage=%s", PROVIDER, LLM_MODEL or "(default)", usage)

    return parsed
