"""AI provider contracts and prompt builders used by the audit steps."""

from .provider import (
    DEFAULT_MODEL,
    DEFAULT_PROVIDER,
    OpenAICompatibleProvider,
    Provider,
    ProviderConfig,
    ProviderAuthError,
    ProviderError,
    ProviderResponseError,
    ProviderUnavailable,
    resolve_provider_config,
)
from .prompts import PROMPT_VERSION, build_review_prompt

__all__ = [
    "DEFAULT_MODEL",
    "DEFAULT_PROVIDER",
    "OpenAICompatibleProvider",
    "PROMPT_VERSION",
    "Provider",
    "ProviderAuthError",
    "ProviderConfig",
    "ProviderError",
    "ProviderResponseError",
    "ProviderUnavailable",
    "build_review_prompt",
    "resolve_provider_config",
]
