"""Re-scope the pinned /fast fields when a fallback changes the active route."""

from __future__ import annotations

from typing import Any


def rescope_fast_fields(agent: Any) -> None:
    """Drop the old route's ``speed``/``service_tier`` from ``agent.request_overrides`` and pin the current one's.

    A static /fast tier is resolved once, for the primary, and lives on the agent, so without this an Anthropic
    ``speed`` reached OpenAI's strict request check. Call it on the new route, before the custom-provider
    ``extra_body`` merge (a tier the new provider configures there stays). Bounded auto/cold windows need no
    pin: ``effective_request_overrides`` resolves them per request."""
    from agent.fast_mode import STATIC_TIERS
    from hermes_cli.models import resolve_fast_mode_overrides

    def without_fast(fields: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in fields.items() if k not in ("speed", "service_tier")}

    overrides = without_fast(getattr(agent, "request_overrides", None) or {})
    if isinstance(overrides.get("extra_body"), dict):
        overrides["extra_body"] = without_fast(overrides["extra_body"])
        if not overrides["extra_body"]:
            del overrides["extra_body"]
    tier = getattr(agent, "service_tier", None)
    if tier in STATIC_TIERS:
        base_url = agent.base_url
        if agent.api_mode == "anthropic_messages":
            base_url = getattr(agent, "_anthropic_base_url", None) or base_url
        overrides.update(resolve_fast_mode_overrides(agent.model, provider=agent.provider, base_url=base_url, tier=tier) or {})
    agent.request_overrides = overrides
