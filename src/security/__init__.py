"""Security/privacy validation utilities (issue: security and privacy
validation, M6). Not a runtime feature of the reasoning pipeline itself —
this package holds the network allowlist, the socket-level enforcement
guard, and log-redaction helpers used to validate and enforce the
guarantees documented in docs/privacy.md.
"""

from .log_redaction import redact_secrets, safe_log_excerpt
from .network_guard import NetworkGuard, UnexpectedOutboundConnectionError
from .network_policy import ALLOWED_EXTERNAL_HOSTS, is_allowed_external_host

__all__ = [
    "NetworkGuard",
    "UnexpectedOutboundConnectionError",
    "ALLOWED_EXTERNAL_HOSTS",
    "is_allowed_external_host",
    "redact_secrets",
    "safe_log_excerpt",
]
