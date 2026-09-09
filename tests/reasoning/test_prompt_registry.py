"""Tests for PromptRegistry.

Covers:
- Valid prompt loading
- Latest-version resolution
- Explicit-version resolution (match and mismatch)
- Multiple prompts loaded simultaneously
- Missing prompt ID
- Missing (mismatched) version
- Malformed YAML
- Schema validation failures (missing field, bad version, bad id)
- Deterministic hashing
- Hash changes when artifact changes
- Prompt hash logged alongside an LLM call
- prompt_hash field present on GenerationResult
- Existing LLM call without prompt_hash still works (backward compat)
- All real prompts/ YAML files pass schema validation (CI gate)
"""

import json
import textwrap
from pathlib import Path

import pytest
import responses

from src.models import Alert, Severity
from src.reasoning.context_window import CorrelationContext
from src.reasoning.llm_client import LLMClient
from src.reasoning.prompt_registry import (
    PromptArtifact,
    PromptNotFoundError,
    PromptRegistry,
    PromptValidationError,
    PromptVersionError,
    _DEFAULT_PROMPTS_DIR,
    get_prompt_registry,
)

HOST = "http://localhost:11434"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_yaml(tmp_path: Path, filename: str, content: str) -> Path:
    p = tmp_path / filename
    p.write_text(textwrap.dedent(content), encoding="utf-8")
    return p


def _minimal_yaml(
    id: str = "test-prompt",
    version: str = "1.0.0",
    template: str = "Hello {name}",
    extra: str = "",
) -> str:
    return f"""\
id: {id}
version: "{version}"
template: |
  {template}
changelog:
  - version: "{version}"
    date: "2026-01-01"
    description: "initial"
{extra}
"""


def _ollama_ok(text: str = "ok") -> dict:
    return {"response": text, "prompt_eval_count": 5, "eval_count": 3}


# ---------------------------------------------------------------------------
# 1. Valid prompt loading
# ---------------------------------------------------------------------------


def test_load_valid_prompt(tmp_path):
    _write_yaml(tmp_path, "test-prompt.yaml", _minimal_yaml())
    registry = PromptRegistry(prompts_dir=tmp_path)

    artifact = registry.get("test-prompt")

    assert isinstance(artifact, PromptArtifact)
    assert artifact.id == "test-prompt"
    assert artifact.version == "1.0.0"
    assert "Hello" in artifact.template
    assert len(artifact.hash) == 64  # SHA-256 hex


# ---------------------------------------------------------------------------
# 2. Latest-version resolution
# ---------------------------------------------------------------------------


def test_get_latest_version(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="2.3.1"))
    registry = PromptRegistry(prompts_dir=tmp_path)

    artifact = registry.get("p")  # default version="latest"

    assert artifact.version == "2.3.1"


# ---------------------------------------------------------------------------
# 3. Explicit-version resolution — match
# ---------------------------------------------------------------------------


def test_get_explicit_version_match(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="1.2.3"))
    registry = PromptRegistry(prompts_dir=tmp_path)

    artifact = registry.get("p", version="1.2.3")

    assert artifact.version == "1.2.3"


# ---------------------------------------------------------------------------
# 4. Explicit-version resolution — mismatch raises PromptVersionError
# ---------------------------------------------------------------------------


def test_get_explicit_version_mismatch(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="1.0.0"))
    registry = PromptRegistry(prompts_dir=tmp_path)

    with pytest.raises(PromptVersionError, match="1.0.0"):
        registry.get("p", version="99.0.0")


# ---------------------------------------------------------------------------
# 5. Multiple prompts loaded simultaneously
# ---------------------------------------------------------------------------


def test_multiple_prompts_loaded(tmp_path):
    for name in ("alpha", "beta", "gamma"):
        _write_yaml(tmp_path, f"{name}.yaml", _minimal_yaml(id=name))
    registry = PromptRegistry(prompts_dir=tmp_path)

    assert registry.list_ids() == ["alpha", "beta", "gamma"]
    for name in ("alpha", "beta", "gamma"):
        assert registry.get(name).id == name


# ---------------------------------------------------------------------------
# 6. Missing prompt ID
# ---------------------------------------------------------------------------


def test_missing_prompt_id(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p"))
    registry = PromptRegistry(prompts_dir=tmp_path)

    with pytest.raises(PromptNotFoundError):
        registry.get("nonexistent")


def test_missing_prompt_id_error_lists_available(tmp_path):
    _write_yaml(tmp_path, "real.yaml", _minimal_yaml(id="real"))
    registry = PromptRegistry(prompts_dir=tmp_path)

    with pytest.raises(PromptNotFoundError, match="real"):
        registry.get("ghost")


# ---------------------------------------------------------------------------
# 7. Malformed YAML raises PromptValidationError
# ---------------------------------------------------------------------------


def test_malformed_yaml_raises(tmp_path):
    (tmp_path / "bad.yaml").write_text("key: [\nunot closed", encoding="utf-8")

    with pytest.raises(PromptValidationError, match="YAML parse error"):
        PromptRegistry(prompts_dir=tmp_path)


# ---------------------------------------------------------------------------
# 8. Schema validation failures
# ---------------------------------------------------------------------------


def test_schema_missing_template_raises(tmp_path):
    yaml_content = """\
id: no-template
version: "1.0.0"
changelog:
  - version: "1.0.0"
    date: "2026-01-01"
    description: "missing template field"
"""
    _write_yaml(tmp_path, "no-template.yaml", yaml_content)

    with pytest.raises(PromptValidationError, match="Schema validation"):
        PromptRegistry(prompts_dir=tmp_path)


def test_schema_missing_changelog_raises(tmp_path):
    yaml_content = """\
id: no-changelog
version: "1.0.0"
template: |
  Hello {name}
"""
    _write_yaml(tmp_path, "no-changelog.yaml", yaml_content)

    with pytest.raises(PromptValidationError, match="Schema validation"):
        PromptRegistry(prompts_dir=tmp_path)


def test_schema_bad_version_raises(tmp_path):
    _write_yaml(
        tmp_path,
        "bad-ver.yaml",
        _minimal_yaml(id="bad-ver", version="not-semver"),
    )

    with pytest.raises(PromptValidationError, match="Schema validation"):
        PromptRegistry(prompts_dir=tmp_path)


def test_schema_bad_id_raises(tmp_path):
    yaml_content = """\
id: BadID_With_Underscores
version: "1.0.0"
template: |
  Hello
changelog:
  - version: "1.0.0"
    date: "2026-01-01"
    description: "bad id"
"""
    _write_yaml(tmp_path, "bad-id.yaml", yaml_content)

    with pytest.raises(PromptValidationError, match="Schema validation"):
        PromptRegistry(prompts_dir=tmp_path)


def test_schema_non_mapping_yaml_raises(tmp_path):
    (tmp_path / "list.yaml").write_text("- one\n- two\n", encoding="utf-8")

    with pytest.raises(PromptValidationError, match="YAML mapping"):
        PromptRegistry(prompts_dir=tmp_path)


def test_duplicate_id_raises(tmp_path):
    """Two YAML files with the same id field must raise PromptValidationError.
    Silent overwrite would make the registry non-deterministic."""
    for fname in ("a.yaml", "b.yaml"):
        _write_yaml(tmp_path, fname, _minimal_yaml(id="same"))

    with pytest.raises(PromptValidationError, match="Duplicate prompt id"):
        PromptRegistry(prompts_dir=tmp_path)


def test_unquoted_yaml_date_accepted(tmp_path):
    """PyYAML parses unquoted dates as datetime.date objects.  The registry
    must accept them and normalise to ISO string without raising."""
    yaml_content = (
        'id: p\n'
        'version: "1.0.0"\n'
        'template: |\n'
        '  Hello\n'
        'changelog:\n'
        '  - version: "1.0.0"\n'
        '    date: 2026-09-09\n'   # unquoted — PyYAML parses as datetime.date
        '    description: test\n'
    )
    (tmp_path / "p.yaml").write_text(yaml_content, encoding="utf-8")
    registry = PromptRegistry(prompts_dir=tmp_path)
    assert registry.get("p").version == "1.0.0"


# ---------------------------------------------------------------------------
# 9. Deterministic hashing
# ---------------------------------------------------------------------------


def test_hash_is_deterministic(tmp_path):
    """Same YAML content loaded twice produces the same hash."""
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="1.0.0", template="Hi {x}"))
    r1 = PromptRegistry(prompts_dir=tmp_path)
    r2 = PromptRegistry(prompts_dir=tmp_path)

    assert r1.get("p").hash == r2.get("p").hash


def test_hash_is_64_hex_chars(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml())
    registry = PromptRegistry(prompts_dir=tmp_path)

    h = registry.get("test-prompt").hash
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


# ---------------------------------------------------------------------------
# 10. Hash changes when the prompt artifact changes
# ---------------------------------------------------------------------------


def test_hash_changes_on_template_change(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", template="Original {x}"))
    h1 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", template="Modified {x}"))
    h2 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    assert h1 != h2


def test_hash_changes_on_version_bump(tmp_path):
    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="1.0.0"))
    h1 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p", version="1.1.0"))
    h2 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    assert h1 != h2


def test_hash_does_not_change_on_yaml_whitespace(tmp_path):
    """YAML formatting differences must not affect the hash (hash is over
    parsed field values, not raw bytes)."""
    compact = "id: p\nversion: \"1.0.0\"\ntemplate: |\n  Hello\nchangelog:\n  - version: \"1.0.0\"\n    date: \"2026-01-01\"\n    description: \"x\"\n"
    spaced = "id: p\nversion: \"1.0.0\"\ntemplate: |\n  Hello\n\nchangelog:\n  - version: \"1.0.0\"\n    date: \"2026-01-01\"\n    description: \"x\"\n"

    (tmp_path / "p.yaml").write_text(compact, encoding="utf-8")
    h1 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    (tmp_path / "p.yaml").write_text(spaced, encoding="utf-8")
    h2 = PromptRegistry(prompts_dir=tmp_path).get("p").hash

    assert h1 == h2


# ---------------------------------------------------------------------------
# 11. Prompt hash logged alongside LLM call
# ---------------------------------------------------------------------------


@responses.activate
def test_prompt_hash_appears_in_llm_log(tmp_path, caplog):
    """The hash passed to generate() appears in the llm_request log line."""
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ollama_ok(), status=200)

    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p"))
    registry = PromptRegistry(prompts_dir=tmp_path)
    artifact = registry.get("p")

    client = LLMClient(host=HOST)
    with caplog.at_level("INFO"):
        client.generate("hello", model="phi4-mini", prompt_hash=artifact.hash)

    log_text = "\n".join(r.message for r in caplog.records)
    assert "prompt_hash" in log_text
    assert artifact.hash in log_text


# ---------------------------------------------------------------------------
# 12. GenerationResult carries prompt_hash
# ---------------------------------------------------------------------------


@responses.activate
def test_generation_result_carries_hash(tmp_path):
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ollama_ok(), status=200)

    _write_yaml(tmp_path, "p.yaml", _minimal_yaml(id="p"))
    registry = PromptRegistry(prompts_dir=tmp_path)
    artifact = registry.get("p")

    client = LLMClient(host=HOST)
    result = client.generate("hi", model="phi4-mini", prompt_hash=artifact.hash)

    assert result.prompt_hash == artifact.hash


@responses.activate
def test_generation_result_hash_none_when_omitted():
    """Backward compat: prompt_hash defaults to None."""
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ollama_ok(), status=200)

    client = LLMClient(host=HOST)
    result = client.generate("hi", model="phi4-mini")

    assert result.prompt_hash is None


# ---------------------------------------------------------------------------
# 13. Empty prompts dir
# ---------------------------------------------------------------------------


def test_empty_prompts_dir(tmp_path):
    registry = PromptRegistry(prompts_dir=tmp_path)
    assert registry.list_ids() == []


# ---------------------------------------------------------------------------
# 14. CI gate: all real prompts/ YAML files pass schema validation
# ---------------------------------------------------------------------------


def test_all_prompt_yamls_pass_schema_validation():
    """Loads every .yaml in the real prompts/ directory through the registry.

    This is the CI schema-validation gate. It fails if any prompt YAML has
    an invalid schema, malformed YAML, or missing required fields, and
    prevents prompt files from drifting out of spec undetected.

    Uses PromptRegistry() directly to avoid touching the module singleton.
    """
    registry = PromptRegistry(prompts_dir=_DEFAULT_PROMPTS_DIR)
    ids = registry.list_ids()
    assert len(ids) > 0, "prompts/ directory must contain at least one YAML file"

    # All four application prompts must be present.
    for expected_id in ("triage", "triage-retry", "campaign", "secondary-validation"):
        assert expected_id in ids, f"Expected prompt id '{expected_id}' not found"
        artifact = registry.get(expected_id)
        assert artifact.template.strip(), f"Prompt '{expected_id}' has empty template"
        assert len(artifact.hash) == 64


# ---------------------------------------------------------------------------
# 15. list_ids returns sorted list
# ---------------------------------------------------------------------------


def test_list_ids_is_sorted(tmp_path):
    for name in ("zebra", "apple", "mango"):
        _write_yaml(tmp_path, f"{name}.yaml", _minimal_yaml(id=name))
    registry = PromptRegistry(prompts_dir=tmp_path)

    assert registry.list_ids() == ["apple", "mango", "zebra"]


# ---------------------------------------------------------------------------
# 16. get_prompt_registry(prompts_dir=X) does not clobber the singleton
# ---------------------------------------------------------------------------


def test_get_prompt_registry_with_prompts_dir_does_not_clobber_singleton(tmp_path):
    """Passing prompts_dir to get_prompt_registry() must return a transient
    registry without replacing the module singleton.  If it did clobber,
    subsequent bare calls would return the tmp_path registry instead of the
    real prompts/ one."""
    _write_yaml(tmp_path, "custom.yaml", _minimal_yaml(id="custom"))

    # Get the singleton before.
    before = get_prompt_registry()

    # Call with an override dir — must not change the singleton.
    transient = get_prompt_registry(prompts_dir=tmp_path)
    assert "custom" in transient.list_ids()

    # The singleton must be unchanged.
    after = get_prompt_registry()
    assert after is before
    assert "custom" not in after.list_ids()


# ---------------------------------------------------------------------------
# 17. End-to-end: triage call logs the prompt hash
# ---------------------------------------------------------------------------


def _make_alert(**overrides) -> Alert:
    from datetime import datetime, timezone
    defaults = dict(
        id="a-1",
        ts=datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc),
        severity=Severity.HIGH,
        rule_id="5710",
        rule_description="sshd: failed password",
        source_ip="203.0.113.1",
        dest_ip="10.0.0.5",
        user="root",
        agent_id="web-01",
        raw_log="test log",
        source="wazuh",
    )
    defaults.update(overrides)
    return Alert(**defaults)


def _empty_context(alert_id: str = "a-1") -> CorrelationContext:
    return CorrelationContext(
        alert_id=alert_id,
        related_alerts=[],
        summary_text="",
        token_estimate=0,
        truncated=False,
    )


def _valid_triage_json() -> dict:
    return {
        "verdict": "escalate",
        "confidence": 0.85,
        "reasoning_steps": ["step"],
        "recommended_actions": ["action"],
        "extracted_iocs": [],
    }


@responses.activate
def test_triage_call_logs_triage_prompt_hash(caplog):
    """AlertTriager.triage() must log the triage prompt hash in the
    llm_request log line."""
    from src.reasoning.triage import AlertTriager
    from src.reasoning.triage_prompts import get_triage_prompt_artifact

    responses.add(
        responses.POST, f"{HOST}/api/generate",
        json={"response": json.dumps(_valid_triage_json()), "prompt_eval_count": 10, "eval_count": 5},
        status=200,
    )

    client = LLMClient(host=HOST, retry_backoff_seconds=0.001)
    triager = AlertTriager(client, model="phi4-mini")

    with caplog.at_level("INFO"):
        triager.triage(_make_alert(), _empty_context())

    expected_hash = get_triage_prompt_artifact().hash
    log_text = "\n".join(r.message for r in caplog.records)
    assert "prompt_hash" in log_text
    assert expected_hash in log_text


@responses.activate
def test_campaign_call_logs_campaign_prompt_hash(caplog, tmp_path):
    """CampaignCorrelator.correlate() must log the campaign prompt hash."""
    from src.reasoning.campaign_correlator import CampaignCorrelator
    from src.reasoning.ollama_client import OllamaClient
    from src.reasoning.prompts import get_campaign_prompt_artifact
    from src.wazuh.storage import AlertStore

    llm_response = json.dumps({"campaign_flag": False, "related_alert_ids": [], "reasoning": "none"})
    responses.add(
        responses.POST, f"{HOST}/api/generate",
        json={"response": llm_response},
        status=200,
    )

    store = AlertStore(dsn=f"sqlite:///{tmp_path / 'test.db'}")
    alert = _make_alert()
    store.save_all([alert])

    client = OllamaClient(host=HOST, model="phi4-mini")
    correlator = CampaignCorrelator(store=store, llm_client=client)

    with caplog.at_level("INFO"):
        correlator.correlate(alert)

    expected_hash = get_campaign_prompt_artifact().hash
    log_text = "\n".join(r.message for r in caplog.records)
    assert "prompt_hash" in log_text
    assert expected_hash in log_text
