from src.security.log_redaction import redact_secrets, safe_log_excerpt


def test_redacts_aws_key_id():
    text = "found key AKIAIOSFODNN7EXAMPLE in the log"
    assert "AKIAIOSFODNN7EXAMPLE" not in redact_secrets(text)
    assert "[REDACTED_AWS_KEY_ID]" in redact_secrets(text)


def test_redacts_bearer_token():
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig"
    redacted = redact_secrets(text)
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
    assert "[REDACTED_BEARER_TOKEN]" in redacted


def test_redacts_private_key_block():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJ...\n-----END RSA PRIVATE KEY-----"
    redacted = redact_secrets(text)
    assert "MIIBogIBAAJ" not in redacted
    assert "[REDACTED_PRIVATE_KEY]" in redacted


def test_redacts_api_key_assignment():
    text = 'config: api_key="sk-abcdef1234567890abcdef"'
    redacted = redact_secrets(text)
    assert "sk-abcdef1234567890abcdef" not in redacted
    assert "[REDACTED_API_KEY]" in redacted


def test_redacts_otx_header_style_key():
    text = "X-OTX-API-KEY: 0123456789abcdef0123456789abcdef"
    redacted = redact_secrets(text)
    assert "0123456789abcdef0123456789abcdef" not in redacted


def test_redacts_password_assignment():
    text = "login failed for user admin, password=hunter2secret"
    redacted = redact_secrets(text)
    assert "hunter2secret" not in redacted
    assert "[REDACTED_PASSWORD]" in redacted


def test_leaves_ordinary_alert_content_untouched():
    # Source IPs, usernames, hostnames are expected SOC data, not secrets —
    # redact_secrets must not touch them.
    text = "failed login for user jdoe from 203.0.113.9 on host web-01"
    assert redact_secrets(text) == text


def test_empty_and_none_like_input():
    assert redact_secrets("") == ""
    assert safe_log_excerpt("") == ""


def test_safe_log_excerpt_leaves_short_text_untouched():
    text = "verdict=escalate confidence=0.9"
    assert safe_log_excerpt(text) == text


def test_safe_log_excerpt_truncates_long_text():
    text = "x" * 2000
    excerpt = safe_log_excerpt(text, max_chars=500)
    assert len(excerpt) < 2000
    assert excerpt.startswith("x" * 500)
    assert "more chars omitted" in excerpt


def test_safe_log_excerpt_redacts_before_truncating():
    # A secret near the start of a long text must still be caught even
    # though the text as a whole gets truncated.
    text = "AKIAIOSFODNN7EXAMPLE " + ("y" * 2000)
    excerpt = safe_log_excerpt(text, max_chars=500)
    assert "AKIAIOSFODNN7EXAMPLE" not in excerpt
    assert "[REDACTED_AWS_KEY_ID]" in excerpt
