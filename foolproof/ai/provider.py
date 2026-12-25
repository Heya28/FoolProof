"""Provider-neutral contracts for Step 2 AI calls.

Step 2 depends on a small interface instead of an SDK. This keeps prompt and review
logic testable without network access, and lets a provider be selected by settings.
The first concrete configuration is DashScope's OpenAI-compatible endpoint for the
Singapore Model Studio region.
"""
from __future__ import annotations

import os
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Mapping, Protocol


DEFAULT_PROVIDER = "dashscope"
DEFAULT_MODEL = "qwen3.8-flash"
DEFAULT_DASHSCOPE_BASE_URL = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
DEFAULT_DASHSCOPE_KEY_ENV = "DASHSCOPE_API_KEY"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"


class Provider(Protocol):
    """The only operation Step 2 needs from an AI provider."""

    def complete(self, prompt: str, model: str, seed: int) -> str:
        """Return the provider's text response for one prompt."""


class ProviderError(Exception):
    """Base error raised by a provider before Step 2 maps it to an audit code."""


class ProviderAuthError(ProviderError):
    """The provider rejected or did not receive credentials."""


class ProviderUnavailable(ProviderError):
    """The provider was temporarily unavailable or rate limited."""


class ProviderResponseError(ProviderError):
    """The provider returned a response without usable completion text."""


@dataclass(frozen=True)
class ProviderConfig:
    """Resolved configuration for an OpenAI-compatible provider."""

    name: str
    base_url: str
    api_key_env: str | None

    def api_key(self, environ: Mapping[str, str] | None = None) -> str | None:
        """Read the key by name without ever storing the secret in the config."""

        values = os.environ if environ is None else environ
        return values.get(self.api_key_env) if self.api_key_env else None


@dataclass
class OpenAICompatibleProvider:
    """Minimal HTTP client for OpenAI-compatible chat-completions endpoints.

    Keeping this client small avoids coupling Step 2 to one vendor SDK. The client
    never logs or includes the API key in an exception message.
    """

    config: ProviderConfig
    timeout_s: int = 30
    environ: Mapping[str, str] | None = None

    def complete(self, prompt: str, model: str, seed: int) -> str:
        api_key = self.config.api_key(self.environ)
        if self.config.api_key_env and not api_key:
            raise ProviderAuthError(f"Missing API key in {self.config.api_key_env}.")

        payload = json.dumps(
            {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0,
                "seed": seed,
            }
        ).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        request = urllib.request.Request(
            f"{self.config.base_url.rstrip('/')}/chat/completions",
            data=payload,
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise ProviderAuthError("The provider rejected the API key.") from exc
            if exc.code == 408 or exc.code == 429 or exc.code >= 500:
                raise ProviderUnavailable("The provider is temporarily unavailable.") from exc
            raise ProviderError(f"The provider returned HTTP {exc.code}.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderUnavailable("The provider could not be reached.") from exc
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderResponseError("The provider returned invalid JSON.") from exc

        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderResponseError("The provider response had no completion text.") from exc
        if not isinstance(content, str):
            raise ProviderResponseError("The provider completion was not text.")
        return content


def resolve_provider_config(
    settings: Mapping[str, object] | None = None,
    environ: Mapping[str, str] | None = None,
) -> ProviderConfig:
    """Resolve provider endpoint and key name from audit settings.

    ``dashscope`` is the safe default. ``ollama`` targets the local Ollama server and
    intentionally has no credential. ``openai_compatible`` supports another compatible
    provider; its endpoint and key are supplied through environment variables.
    """

    values = settings or {}
    provider = str(values.get("provider") or DEFAULT_PROVIDER)
    if provider == "dashscope":
        return ProviderConfig(DEFAULT_PROVIDER, DEFAULT_DASHSCOPE_BASE_URL, DEFAULT_DASHSCOPE_KEY_ENV)

    if provider == "ollama":
        return ProviderConfig("ollama", DEFAULT_OLLAMA_BASE_URL, None)

    if provider == "openai_compatible":
        env = os.environ if environ is None else environ
        base_url = env.get("FOOLPROOF_AI_BASE_URL")
        if not base_url:
            raise ValueError("FOOLPROOF_AI_BASE_URL is required for openai_compatible")
        return ProviderConfig(provider, base_url.rstrip("/"), "FOOLPROOF_AI_API_KEY")

    raise ValueError(f"unknown AI provider: {provider}")
