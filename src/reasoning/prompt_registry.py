"""PromptRegistry — load and serve versioned prompt YAML artifacts.

Each YAML file in the ``prompts/`` directory is a single prompt artifact
(one current version + its changelog).  The registry loads every file at
construction, validates each against ``PromptSchema``, and exposes them
by id via ``get()``.

Hashing
-------
``PromptArtifact.hash`` is the SHA-256 hex digest of:

    "<id>\\n<version>\\n<template>"

encoded as UTF-8.  This is computed on the *parsed* field values (not on
raw YAML bytes), so YAML formatting differences and Windows/Linux line
ending variations in the YAML file itself do not affect the hash.
Two artifacts with the same id, version, and template always produce the
same hash regardless of how the YAML was written.

Usage
-----
    from src.reasoning.prompt_registry import get_prompt_registry

    registry = get_prompt_registry()
    artifact = registry.get("triage")       # latest (only) version
    artifact = registry.get("triage", version="1.0.0")
    print(artifact.hash)
    rendered = artifact.template.format(severity=..., ...)
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field, field_validator

# Default location: <repo_root>/prompts/
_DEFAULT_PROMPTS_DIR = Path(__file__).resolve().parents[2] / "prompts"

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_KEBAB_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z][a-z0-9]*)*$")


# ---------------------------------------------------------------------------
# Pydantic schema for one prompt YAML file
# ---------------------------------------------------------------------------


class ChangelogEntry(BaseModel):
    version: str
    date: str
    description: str

    @field_validator("version")
    @classmethod
    def version_is_semver(cls, v: str) -> str:
        if not _SEMVER_RE.match(v):
            raise ValueError(f"changelog version must be MAJOR.MINOR.PATCH, got '{v}'")
        return v

    @field_validator("date", mode="before")
    @classmethod
    def normalise_date(cls, v: object) -> str:
        """Accept ISO date strings and datetime.date objects.

        PyYAML parses unquoted YAML dates (e.g. 2026-09-09) as
        datetime.date, not str.  Normalise either form to 'YYYY-MM-DD'.
        """
        import datetime as _dt
        if isinstance(v, _dt.date):
            return v.isoformat()
        if isinstance(v, str):
            return v
        raise ValueError(f"date must be a string or date, got {type(v).__name__}")


class PromptSchema(BaseModel):
    id: str
    version: str
    template: str = Field(..., min_length=1)
    changelog: list[ChangelogEntry] = Field(..., min_length=1)

    @field_validator("id")
    @classmethod
    def id_is_kebab_case(cls, v: str) -> str:
        if not _KEBAB_RE.match(v):
            raise ValueError(
                f"prompt id must be lowercase kebab-case (e.g. 'triage', 'triage-retry'), got '{v}'"
            )
        return v

    @field_validator("version")
    @classmethod
    def version_is_semver(cls, v: str) -> str:
        if not _SEMVER_RE.match(v):
            raise ValueError(f"version must be MAJOR.MINOR.PATCH, got '{v}'")
        return v


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PromptNotFoundError(KeyError):
    """No prompt with the requested id exists in the registry."""


class PromptVersionError(ValueError):
    """The requested version does not match the loaded artifact's version."""


class PromptValidationError(ValueError):
    """A prompt YAML file failed schema validation."""


# ---------------------------------------------------------------------------
# Artifact (immutable, hashed)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PromptArtifact:
    """An immutable, validated prompt artifact with a pre-computed hash.

    ``template`` is the raw template string with ``{placeholder}`` slots.
    Call ``template.format(...)`` to render it with alert/context data.

    ``hash`` is the SHA-256 hex digest of ``id + version + template`` and
    uniquely identifies this exact prompt artifact for logging.
    """

    id: str
    version: str
    template: str
    hash: str


def _compute_hash(schema: PromptSchema) -> str:
    """SHA-256 of canonical prompt content: '<id>\\n<version>\\n<template>'."""
    canonical = f"{schema.id}\n{schema.version}\n{schema.template}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class PromptRegistry:
    """Loads and caches all prompt YAML artifacts from ``prompts_dir``.

    Raises ``PromptValidationError`` at construction if any file fails
    schema validation — fail-fast, consistent with how ``Settings()``
    validates the config at startup rather than deferring to first use.
    """

    def __init__(self, prompts_dir: Optional[str | Path] = None) -> None:
        directory = Path(prompts_dir) if prompts_dir is not None else _DEFAULT_PROMPTS_DIR
        self._artifacts: dict[str, PromptArtifact] = {}
        self._load(directory)

    def _load(self, directory: Path) -> None:
        yaml_files = sorted(directory.glob("*.yaml"))
        for path in yaml_files:
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as exc:
                raise PromptValidationError(
                    f"YAML parse error in {path.name}: {exc}"
                ) from exc

            if not isinstance(raw, dict):
                raise PromptValidationError(
                    f"{path.name} must contain a YAML mapping at the top level"
                )

            try:
                schema = PromptSchema.model_validate(raw)
            except Exception as exc:
                raise PromptValidationError(
                    f"Schema validation failed for {path.name}: {exc}"
                ) from exc

            artifact = PromptArtifact(
                id=schema.id,
                version=schema.version,
                template=schema.template,
                hash=_compute_hash(schema),
            )
            if schema.id in self._artifacts:
                raise PromptValidationError(
                    f"Duplicate prompt id '{schema.id}' declared in {path.name}; "
                    f"id was already loaded from another file in this directory."
                )
            self._artifacts[schema.id] = artifact

    def get(self, id: str, version: str = "latest") -> PromptArtifact:
        """Return the prompt artifact for ``id``.

        ``version="latest"`` (default) returns whatever version is currently
        loaded.  An explicit version string (e.g. ``"1.0.0"``) is validated
        against the loaded artifact's version field; ``PromptVersionError``
        is raised if they don't match, so callers that pin a version get a
        hard failure rather than silently receiving a different version.

        Raises:
            PromptNotFoundError: ``id`` does not exist in the registry.
            PromptVersionError: explicit ``version`` does not match loaded version.
        """
        artifact = self._artifacts.get(id)
        if artifact is None:
            available = ", ".join(sorted(self._artifacts)) or "(none)"
            raise PromptNotFoundError(
                f"No prompt with id '{id}' found. Available ids: {available}"
            )
        if version != "latest" and version != artifact.version:
            raise PromptVersionError(
                f"Prompt '{id}' is at version {artifact.version}, "
                f"but version '{version}' was requested. "
                "Update the caller's version pin or bump the prompt file."
            )
        return artifact

    def list_ids(self) -> list[str]:
        """All loaded prompt IDs, sorted."""
        return sorted(self._artifacts)


# ---------------------------------------------------------------------------
# Module-level singleton (same pattern as get_settings())
# ---------------------------------------------------------------------------

_registry_singleton: Optional[PromptRegistry] = None


def get_prompt_registry(reload: bool = False, prompts_dir: Optional[str | Path] = None) -> PromptRegistry:
    """Return a cached PromptRegistry, loading it on first call.

    ``reload=True`` forces re-loading from disk (useful in tests and when
    prompts are hot-reloaded at runtime).

    ``prompts_dir`` overrides the default ``prompts/`` location.  When
    provided, a *new* registry is returned for that directory without
    touching the module-level singleton — so subsequent bare calls to
    ``get_prompt_registry()`` still return the default registry.
    """
    global _registry_singleton
    if prompts_dir is not None:
        # Return a transient registry for the given directory; do not
        # clobber the default singleton so app code is unaffected.
        return PromptRegistry(prompts_dir=prompts_dir)
    if _registry_singleton is None or reload:
        _registry_singleton = PromptRegistry()
    return _registry_singleton
