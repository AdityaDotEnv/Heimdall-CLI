"""Helpers for logging free-text content (LLM prompts/responses, raw log
lines) without dumping it into stdout unbounded or in full.

None of this claims to be comprehensive PII scrubbing — free text from an
LLM or a SIEM log line can contain almost anything, and pattern-matching
every possible PII shape out of it isn't tractable. What this module does
is narrower and testable: (1) never log more than a bounded excerpt of
free text some caller didn't explicitly ask to log in full, and (2) strip
the small number of *high-confidence, structurally-recognisable* secret
patterns (API keys, bearer tokens, private key blocks) that would be a
much worse leak than ordinary alert data if they ever ended up embedded in
a log line or LLM response. See docs/privacy.md for what this does and
does not cover, and why the alert fields it doesn't touch (source_ip,
user, raw_log) are treated as expected SOC data rather than something to
redact.
"""

from __future__ import annotations

import re

DEFAULT_MAX_LOG_CHARS = 500

# High-confidence secret patterns worth stripping wherever free text is
# logged, regardless of source. Deliberately conservative (structural
# patterns only) to avoid false positives that would make log output
# useless for debugging — this is defense-in-depth against a secret
# leaking through an unexpected path (e.g. a TI provider echoing a
# malformed API key back in an error message), not a substitute for
# never putting secrets in free text in the first place.
_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY_ID]"),
    (re.compile(r"(?i)\bbearer\s+[a-z0-9._-]{20,}"), "[REDACTED_BEARER_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)\b(api[_-]?key|apikey|x-otx-api-key)[\"']?\s*[:=]\s*[\"']?[a-z0-9._-]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\bpassword[\"']?\s*[:=]\s*[\"']?\S{4,}"), "[REDACTED_PASSWORD]"),
]


def redact_secrets(text: str) -> str:
    """Replace high-confidence secret patterns in `text` with a redaction
    marker. Safe to call on arbitrary/untrusted text — matches only
    structurally-recognisable secret shapes, so ordinary content (IPs,
    usernames, log lines) passes through unchanged."""
    if not text:
        return text
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def safe_log_excerpt(text: str, max_chars: int = DEFAULT_MAX_LOG_CHARS) -> str:
    """Return a redacted, length-bounded version of `text` for logging.

    Use this instead of logging raw free text (an LLM response, a raw log
    line) in full — bounding the length keeps one malformed/adversarial
    response from writing an unbounded amount of alert content to stdout,
    and `redact_secrets` catches the highest-confidence secret shapes.
    This does not make `text` safe to log in full; it only bounds the
    blast radius of logging *some* of it for diagnostics.
    """
    if not text:
        return text
    redacted = redact_secrets(text)
    if len(redacted) <= max_chars:
        return redacted
    omitted = len(redacted) - max_chars
    return f"{redacted[:max_chars]}... [{omitted} more chars omitted from log]"
