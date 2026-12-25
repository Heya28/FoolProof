"""Test doubles for AI provider contract tests."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FakeProvider:
    """Small deterministic provider double that records every request."""

    response: str
    calls: list[tuple[str, str, int]] = field(default_factory=list)

    def complete(self, prompt: str, model: str, seed: int) -> str:
        self.calls.append((prompt, model, seed))
        return self.response
