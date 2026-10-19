"""Evidence validation tiers, finding provenance, and structured failure status.

Every forensic finding must carry metadata describing where it came from and
how reliable it is.  This module provides three complementary concepts:

  * **EvidenceTier** — whether the evidence is synthetic test data, captured
    real-tool output replayed from a fixture, or the product of a live run
    against an actual forensic image.  Reports and evaluations must show their
    tier so no-one mistakes a test fixture for a real investigation.

  * **ConfidenceClass** — whether a finding is a direct observation from a tool
    (``observed``) or the result of a heuristic interpretation (``inferred``).
    Injected executable memory regions reported by malfind are *observed*;
    attributing them to a particular malware family is *inferred*.

  * **FindingProvenance** — a stable, per-finding record of how the finding
    was produced: source artifact hash, plugin name and version, row index in
    the plugin's output, processing steps applied, and the evidence tier and
    confidence class.

  * **ForensicStatus** — a structured outcome for any forensic operation that
    can fail.  Silent success-with-empty-results is never acceptable: every
    failure must state its kind and a human-readable reason.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class EvidenceTier(str, Enum):
    """How the evidence was obtained.

    Tests, evaluations, and reports must always record this.  A synthetic test
    that calls itself a real investigation is a lie, and a real investigation
    labelled as synthetic is lost evidence.
    """

    SYNTHETIC_SCHEMA = "synthetic-schema"
    """Generated records matching expected tool output.  Used for fast
    regression tests that validate parsing and processing logic without
    requiring a real forensic tool or image."""

    FIXTURE_REAL_OUTPUT = "fixture-real-output"
    """Captured output from an actual forensic tool run, replayed from a
    committed fixture file.  The original image is not required, but the
    output was produced by a real tool and the fixture records its hash,
    version and command line."""

    REAL_IMAGE = "real-image"
    """Analysis performed against an actual forensic image.  The image,
    tool version and command line must be recorded alongside the results."""


class ConfidenceClass(str, Enum):
    """Whether a finding is a direct tool observation or a heuristic inference.

    Reports must distinguish the two so an analyst knows what they can rely on
    without reading the code.
    """

    OBSERVED = "observed"
    """The finding is a direct, uninterpreted output of a forensic tool.
    Example: malfind reporting an executable memory region."""

    INFERRED = "inferred"
    """The finding is the result of a heuristic applied to tool output.
    Example: attributing an injected section to fileless malware."""


class FindingProvenance(BaseModel):
    """Trace a single forensic finding back to its origin.

    Every finding in a report carries one of these so an analyst can:
    * reproduce it from the raw artifact,
    * verify which tool version produced it, and
    * understand the processing chain that turned raw output into the
      finding they are reading.
    """

    finding_id: str = Field(
        ..., description="Stable identifier for this finding (e.g. 'vol-pslist-row-3')"
    )
    source_artifact: str | None = Field(
        default=None,
        description="Path or URI of the source artifact (memory image, disk image, fixture file)",
    )
    source_artifact_hash: str | None = Field(
        default=None,
        description="SHA-256 hash of the source artifact, for integrity verification",
    )
    plugin_name: str | None = Field(
        default=None, description="Volatility/Autopsy plugin that produced this row"
    )
    plugin_version: str | None = Field(
        default=None, description="Version of the plugin or tool"
    )
    raw_output_reference: str | None = Field(
        default=None,
        description="Reference to the raw output — fixture filename, row index, or JSON path",
    )
    row_index: int | None = Field(
        default=None, description="Zero-based index into the plugin's row list"
    )
    processing_steps: list[str] = Field(
        default_factory=list,
        description="Ordered list of transformations applied (e.g. ['flatten_rows', 'parse_malfind'])",
    )
    evidence_tier: EvidenceTier = Field(
        ..., description="How this evidence was obtained"
    )
    confidence_class: ConfidenceClass = Field(
        default=ConfidenceClass.OBSERVED,
        description="Whether this is a direct observation or a heuristic inference",
    )
    recorded_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="When this provenance record was created",
    )


class ForensicStatusCode(str, Enum):
    """Structured status codes for forensic operations.

    Every forensic failure must produce one of these, so downstream consumers
    can branch on the code without parsing free-text error messages.
    """

    SUCCESS = "success"
    MISSING_EXECUTABLE = "missing_executable"
    UNSUPPORTED_IMAGE_FORMAT = "unsupported_image_format"
    CORRUPT_IMAGE = "corrupt_image"
    PERMISSION_DENIED = "permission_denied"
    PLUGIN_TIMEOUT = "plugin_timeout"
    NONZERO_EXIT = "nonzero_exit"
    EMPTY_OUTPUT = "empty_output"
    MALFORMED_JSON = "malformed_json"
    PARTIAL_PLUGIN_FAILURE = "partial_plugin_failure"
    MISSING_SYMBOLS = "missing_symbols"
    MISSING_DEPENDENCY = "missing_dependency"
    UNKNOWN_ERROR = "unknown_error"


class ForensicStatus(BaseModel):
    """Structured outcome of a forensic operation.

    A ForensicStatus is *always* produced, even on success.  Tests and callers
    check ``is_success`` rather than catching exceptions; exceptions are still
    raised for callers who prefer that style, but every raised exception has a
    ForensicStatus attached as ``status`` attribute.
    """

    code: ForensicStatusCode
    plugin: str | None = Field(default=None, description="Plugin that failed, if applicable")
    reason: str = Field(..., description="Human-readable explanation of what happened")
    exit_code: int | None = Field(default=None, description="Process exit code, if applicable")
    stderr: str | None = Field(default=None, description="Captured stderr, truncated to 2 KiB")
    evidence_tier: EvidenceTier = Field(
        default=EvidenceTier.REAL_IMAGE,
        description="Evidence tier of the operation that produced this status",
    )

    @property
    def is_success(self) -> bool:
        return self.code is ForensicStatusCode.SUCCESS

    @property
    def is_partial(self) -> bool:
        return self.code is ForensicStatusCode.PARTIAL_PLUGIN_FAILURE


class PluginResult(BaseModel):
    """One plugin's execution result, successful or not."""

    plugin: str
    status: ForensicStatus
    rows: list[dict[str, Any]] = Field(default_factory=list)
    provenance: list[FindingProvenance] = Field(default_factory=list)


def hash_file(path: str | Path, algorithm: str = "sha256") -> str:
    """Compute the hex digest of a file, for artifact provenance."""
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def classify_error(exc: Exception, plugin: str | None = None) -> ForensicStatus:
    """Map a caught exception to a structured ForensicStatus.

    This is the single place that decides what status code an exception
    produces, so the mapping is testable and consistent.
    """
    reason = f"{type(exc).__name__}: {exc}"
    stderr = None

    if isinstance(exc, FileNotFoundError):
        msg = str(exc).lower()
        if "executable" in msg or "volatility" in msg or "vol" in msg:
            return ForensicStatus(
                code=ForensicStatusCode.MISSING_EXECUTABLE,
                plugin=plugin,
                reason=reason,
            )
        if "image" in msg or "memory" in msg:
            return ForensicStatus(
                code=ForensicStatusCode.CORRUPT_IMAGE,
                plugin=plugin,
                reason=reason,
            )
        return ForensicStatus(
            code=ForensicStatusCode.MISSING_EXECUTABLE,
            plugin=plugin,
            reason=reason,
        )

    if isinstance(exc, PermissionError):
        return ForensicStatus(
            code=ForensicStatusCode.PERMISSION_DENIED,
            plugin=plugin,
            reason=reason,
        )

    if isinstance(exc, TimeoutError):
        return ForensicStatus(
            code=ForensicStatusCode.PLUGIN_TIMEOUT,
            plugin=plugin,
            reason=reason,
        )

    if isinstance(exc, ValueError):
        msg = str(exc).lower()
        if "json" in msg or "malformed" in msg:
            return ForensicStatus(
                code=ForensicStatusCode.MALFORMED_JSON,
                plugin=plugin,
                reason=reason,
            )
        if "unsupported" in msg or "format" in msg:
            return ForensicStatus(
                code=ForensicStatusCode.UNSUPPORTED_IMAGE_FORMAT,
                plugin=plugin,
                reason=reason,
            )
        return ForensicStatus(
            code=ForensicStatusCode.UNKNOWN_ERROR,
            plugin=plugin,
            reason=reason,
        )

    if isinstance(exc, RuntimeError):
        msg = str(exc)
        # Extract exit code from ForensicsClient error messages
        if "failed (exit" in msg:
            import re

            match = re.search(r"exit (\d+)", msg)
            exit_code = int(match.group(1)) if match else None
            # Check for symbol-related failures
            lower = msg.lower()
            if "symbol" in lower or "isf" in lower or "pdb" in lower:
                return ForensicStatus(
                    code=ForensicStatusCode.MISSING_SYMBOLS,
                    plugin=plugin,
                    reason=reason,
                    exit_code=exit_code,
                )
            return ForensicStatus(
                code=ForensicStatusCode.NONZERO_EXIT,
                plugin=plugin,
                reason=reason,
                exit_code=exit_code,
            )

    return ForensicStatus(
        code=ForensicStatusCode.UNKNOWN_ERROR,
        plugin=plugin,
        reason=reason,
    )
