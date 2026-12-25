from foolproof.discovery.secrets import redact, scan_for_secrets


def test_aws_key_detected_and_redacted():
    source = 'KEY = "AKIAABCDEFGHIJKLMNOP"\nprint(KEY)\n'
    redacted, log = redact(source)
    assert "AKIAABCDEFGHIJKLMNOP" not in redacted
    assert "<SECRET>" in redacted
    assert log == [{"line": 1, "kind": "aws_access_key"}]


def test_line_numbers_stay_aligned_after_redaction():
    source = "a = 1\napi_key = 'sk_live_abcdef1234567890'\nb = 2\n"
    redacted, log = redact(source)
    assert redacted.splitlines()[0] == "a = 1"
    assert redacted.splitlines()[2] == "b = 2"
    assert log[0]["line"] == 2


def test_real_value_never_appears_in_output():
    secret_value = "AKIASUPERSECRETVALUE1"
    source = f'TOKEN = "{secret_value}"\n'
    redacted, log = redact(source)
    assert secret_value not in redacted
    assert all(secret_value not in str(v) for entry in log for v in entry.values())


def test_no_secret_returns_unchanged_text_and_empty_log():
    source = "def add(a, b):\n    return a + b\n"
    redacted, log = redact(source)
    assert redacted == source
    assert log == []


def test_high_entropy_string_literal_detected():
    source = 'CONFIG_VALUE = "xT9kQ2zLp5rW8vB3nF6sD1gH4jM7cQw0eRtYu"\n'
    findings = scan_for_secrets(source)
    assert any(kind == "high_entropy_string" for _, kind, _ in findings)
