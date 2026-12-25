"""Finds likely hard-coded secrets in source code and redacts them.

Only the location and kind of a secret are ever recorded - never the value. Redaction
replaces just the matched span within a line (not the whole line), so `source` and
`redacted` stay aligned line-for-line.
"""
from __future__ import annotations

import math
import re

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("github_token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}")),
    ("jwt", re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}")),
    (
        "assigned_secret",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*["']([^"'\s]{6,})["']"""
        ),
    ),
]

_MIN_ENTROPY = 4.0
_ENTROPY_CANDIDATE = re.compile(r"""["']([A-Za-z0-9+/_=\-]{20,})["']""")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def scan_for_secrets(source_text: str) -> list[tuple[int, str, tuple[int, int]]]:
    """Returns (1-indexed line, kind, (start_col, end_col)) for each suspected secret."""
    findings: list[tuple[int, str, tuple[int, int]]] = []

    for i, line in enumerate(source_text.splitlines(), start=1):
        matched_spans: list[tuple[int, int]] = []

        for kind, pattern in _PATTERNS:
            for match in pattern.finditer(line):
                span = match.span(1) if match.lastindex else match.span()
                findings.append((i, kind, span))
                matched_spans.append(span)

        for match in _ENTROPY_CANDIDATE.finditer(line):
            span = match.span(1)
            if _overlaps(span, matched_spans):
                continue
            if _shannon_entropy(match.group(1)) >= _MIN_ENTROPY:
                findings.append((i, "high_entropy_string", span))
                matched_spans.append(span)

    return findings


def _overlaps(span: tuple[int, int], others: list[tuple[int, int]]) -> bool:
    return any(span[0] < b and span[1] > a for a, b in others)


def redact(source_text: str) -> tuple[str, list[dict]]:
    findings = scan_for_secrets(source_text)
    if not findings:
        return source_text, []

    lines = source_text.splitlines(keepends=True)
    by_line: dict[int, list[tuple[int, int]]] = {}
    for line_no, _kind, span in findings:
        by_line.setdefault(line_no, []).append(span)

    for line_no, spans in by_line.items():
        line = lines[line_no - 1]
        for start, end in sorted(spans, key=lambda s: -s[0]):
            line = line[:start] + "<SECRET>" + line[end:]
        lines[line_no - 1] = line

    redacted_text = "".join(lines)
    secrets_log = [{"line": line_no, "kind": kind} for line_no, kind, _ in findings]
    return redacted_text, secrets_log
