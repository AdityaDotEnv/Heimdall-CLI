# Prompt authoring guidelines

This document describes how to create, version, and validate prompt templates in Heimdall-CLI.

---

## Directory structure

```
prompts/
  triage.yaml
  triage-retry.yaml
  campaign.yaml
  secondary-validation.yaml
```

One YAML file per prompt. Each file holds the **current** version of that prompt plus its full changelog. Git history provides per-version diffs.

---

## Required YAML fields

```yaml
id: triage
version: "1.0.0"
template: |
  Your full prompt text here.
  Use {placeholder} for dynamic values.
changelog:
  - version: "1.0.0"
    date: "2026-09-09"
    description: "Initial version"
```

| Field | Type | Constraints |
|---|---|---|
| `id` | string | Lowercase kebab-case, e.g. `triage`, `triage-retry`; **unique across all files** |
| `version` | string | Semantic version `MAJOR.MINOR.PATCH` |
| `template` | string | Non-empty; uses `{placeholder}` for dynamic values |
| `changelog` | list | At least one entry; each entry has `version`, `date`, `description` |

Changelog `date` should be quoted in YAML (`"2026-09-09"`) or written as an unquoted ISO date — both are accepted. The most recent changelog entry's `version` should match the file's top-level `version` field.

---

## Prompt ID conventions

- Lowercase kebab-case only: `a-z`, `0-9`, `-`
- Must start with a letter
- Match the YAML filename stem: `triage.yaml` → id `triage`
- Use a hyphen to qualify related prompts: `triage-retry` for the triage format-reminder
- **Must be unique across all files in `prompts/`.** Two files with the same `id` raise a `PromptValidationError` at load time.

---

## Versioning rules

Bump `version` when:

| Change | Version bump |
|---|---|
| Placeholder added, renamed, or removed | `MAJOR` |
| Output schema changed (affects callers) | `MAJOR` |
| Prompt wording changed (may affect LLM behaviour) | `MINOR` |
| Typo fix, whitespace change, clarification | `PATCH` |

Add a `changelog` entry for every version bump. The current `version` field and the first changelog entry must always agree.

**Do not edit an existing prompt version's `template` without bumping the version.** Hashes are computed from `id + version + template`; silently changing the template while keeping the version breaks reproducibility.

---

## Latest-version behaviour

`PromptRegistry.get(id)` (with `version="latest"`, the default) returns the single loaded version for that id — there is exactly one version per file at any given time. Callers that need stability across deploys should pin an explicit version:

```python
artifact = registry.get("triage", version="1.0.0")
```

A version mismatch raises `PromptVersionError` immediately, forcing an intentional update rather than silently using the wrong version.

---

## Hashing and reproducibility

Every loaded `PromptArtifact` has a `hash` field: the SHA-256 hex digest of:

```
"<id>\n<version>\n<template>"
```

encoded as UTF-8. This is computed on **parsed field values** (not raw YAML bytes), so YAML formatting changes — comments, whitespace, line endings — do not affect the hash. The same artifact produces the same hash on Windows and Linux.

The hash is logged alongside every LLM call that uses a registered prompt:

```
llm_request model=phi4-mini prompt_tokens=... duration_s=... prompt_hash=3a7f...
```

Use this hash to tie an LLM call in the logs back to an exact prompt version in git.

---

## Retrieving a prompt with PromptRegistry

```python
from src.reasoning.prompt_registry import get_prompt_registry

registry = get_prompt_registry()          # cached singleton
artifact = registry.get("triage")         # latest
artifact = registry.get("triage", version="1.0.0")  # pinned

rendered = artifact.template.format(
    severity="high",
    source_ip="1.2.3.4",
    # ... all placeholders
)
```

`get_prompt_registry()` loads all YAML files once on first call and caches the result. Pass `reload=True` to force a re-load (useful in tests).

### Prompt artifact accessors (existing callers)

Each `build_*_prompt()` function in `src/reasoning/` renders the template and returns a plain `str`. The corresponding `get_*_prompt_artifact()` function returns the `PromptArtifact` (and its hash) separately:

```python
from src.reasoning.triage_prompts import build_triage_prompt, get_triage_prompt_artifact

prompt = build_triage_prompt(alert, context)
hash   = get_triage_prompt_artifact().hash
```

---

## Adding a new prompt version

1. Edit `prompts/<id>.yaml`
2. Bump `version` per the rules above
3. Update `template`
4. Add a `changelog` entry
5. Run schema validation (see below) — it must pass before committing

---

## Schema validation

Validation runs automatically as part of the test suite:

```bash
python -m pytest tests/reasoning/test_prompt_registry.py::test_all_prompt_yamls_pass_schema_validation -v
```

Run the full registry test suite:

```bash
python -m pytest tests/reasoning/test_prompt_registry.py -v
```

The CI gate test fails if:
- Any YAML file has invalid syntax
- Any required field is missing or has the wrong type
- Any `id` or `version` violates its format constraint
- The `prompts/` directory is empty

---

## Antares prompts

`src/reasoning/antares_prompts.py` (`ANTARES_SYSTEM_PROMPT`, `build_vulnerability_user_message()`) is **not** in the registry. Antares-350M uses a multi-turn chat-template contract driven through `tokenizer.apply_chat_template()` — it is not a template-in/verdict-out prompt and does not fit the registry's format. It is versioned by git history alone.
