"""Provider-neutral contracts for Step 2 AI calls.

Step 2 depends on a small interface instead of an SDK. This keeps prompt and review
logic testable without network access, and lets a provider be selected by settings.
The first concrete configuration is DashScope's OpenAI-compatible endpoint for the
Singapore Model Studio region.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Mapping, Protocol


DEFAULT_PROVIDER = "dashscope"
DEFAULT_MODEL = "qwen3.8-flash"
DEFAULT_DASHSCOPE_BASE_URL = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
DEFAULT_DASHSCOPE_KEY_ENV = "DASHSCOPE_API_KEY"


class Provider(Protocol):
    """The only operation Step 2 needs from an AI provider."""

    def complete(self, prompt: str, model: str, seed: int) -> str:
        """Return the provider's text response for one prompt."""


@dataclass(frozen=True)
class ProviderConfig:
    """Resolved configuration for an OpenAI-compatible provider."""

    name: str
    base_url: str
    api_key_env: str

    def api_key(self, environ: Mapping[str, str] | None = None) -> str | None:
        """Read the key by name without ever storing the secret in the config."""

        values = os.environ if environ is None else environ
        return values.get(self.api_key_env)


def resolve_provider_config(
    settings: Mapping[str, object] | None = None,
    environ: Mapping[str, str] | None = None,
) -> ProviderConfig:
    """Resolve provider endpoint and key name from audit settings.

    ``dashscope`` is the safe default. ``openai_compatible`` is provided for a later
    compatible provider without changing Step 2's call contract; its endpoint and key
    are supplied through ``FOOLPROOF_AI_BASE_URL`` and ``FOOLPROOF_AI_API_KEY``.
    """

    values = settings or {}
    provider = str(values.get("provider") or DEFAULT_PROVIDER)
    if provider == "dashscope":
        return ProviderConfig(DEFAULT_PROVIDER, DEFAULT_DASHSCOPE_BASE_URL, DEFAULT_DASHSCOPE_KEY_ENV)

    if provider == "openai_compatible":
        env = os.environ if environ is None else environ
        base_url = env.get("FOOLPROOF_AI_BASE_URL")
        if not base_url:
            raise ValueError("FOOLPROOF_AI_BASE_URL is required for openai_compatible")
        return ProviderConfig(provider, base_url.rstrip("/"), "FOOLPROOF_AI_API_KEY")

    raise ValueError(f"unknown AI provider: {provider}")
