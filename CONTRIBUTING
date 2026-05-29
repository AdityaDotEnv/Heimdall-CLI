# Contributing

This document defines how all contributors to this project write commit messages, name branches, open pull requests, and conduct reviews. These conventions exist so the git history stays readable, CI stays predictable, and code review stays focused. Everyone on the team follows these rules without exception, including the person who wrote them.

---

## Conventional commits

Every commit message must follow the Conventional Commits specification. The format is:

```
<type>(<scope>): <short description>

[optional body]

[optional footer]
```

The short description is lowercase, imperative mood, no trailing full stop, and must fit in 72 characters. If you cannot describe the change in 72 characters, the commit is doing too many things.

### Types

| Type       | When to use                                       |
| ---------- | ------------------------------------------------- |
| `feat`     | A new capability visible to users or other layers |
| `fix`      | A bug fix                                         |
| `refactor` | Code restructuring with no behaviour change       |
| `perf`     | A change that improves performance                |
| `test`     | Adding or fixing tests, no production code change |
| `docs`     | Documentation only — README, DESIGN, docstrings   |
| `chore`    | Build scripts, dependency updates, config changes |
| `ci`       | Changes to GitHub Actions workflows               |
| `revert`   | Reverting a previous commit                       |

Never use `misc`, `update`, `stuff`, or any other informal type. If the change does not fit a type above, the change needs to be split into smaller commits that do.

### Scopes

Scopes map directly to the system layers defined in DESIGN.md. Use exactly one of these:

`collection`, `detection`, `xai`, `llm`, `forensics`, `orchestration`, `cli`, `models`, `config`, `ci`, `docs`

A commit that touches multiple scopes is a commit that should have been multiple commits.

### Examples

```
feat(detection): add LSTM sequence anomaly detection model

fix(cli): handle empty alert list gracefully on startup

refactor(llm): extract prompt templates into registry module

perf(detection): cache SHAP background dataset on explainer init

test(forensics): add integration test for Volatility3 pslist plugin

docs(design): add information hierarchy rules to UI aesthetics section

chore(config): bump Volatility3 to 2.7.0

ci: add ruff linting step to pull request workflow
```

### Breaking changes

If a commit changes a data contract, API shape, or config schema in a way that breaks existing behaviour, append a `!` after the type and scope, and add a `BREAKING CHANGE:` footer explaining what changed and what callers must do.

```
feat(models)!: rename ThreatClassification.score to confidence_score

BREAKING CHANGE: ThreatClassification.score has been renamed to
confidence_score to align with the LLM output schema. Update all
callers that reference .score directly.
```

---

## Branch naming

Branch names follow a flat structure: `<type>/<short-description>`. The type matches the conventional commit type the branch will produce. The description is lowercase, hyphen-separated, and specific enough that anyone reading the branch list understands what is in progress.

```
feat/lstm-sequence-anomaly-detection
fix/cli-empty-alert-crash
refactor/prompt-template-registry
test/volatility3-pslist-integration
docs/design-ui-aesthetics
chore/bump-volatility3-2.7.0
ci/add-ruff-lint-step
```

Never use your name, a ticket number alone, or a date as a branch name. Never use `main`, `master`, `dev`, or `staging` for feature work. Never push directly to `main`.

---

## Pull requests

### Before opening a PR

The branch must be rebased onto the latest `main`, not merged. All CI checks must pass locally before opening. If the PR introduces a new module, the module has at least one unit test. If the PR changes a data contract, DESIGN.md is updated in the same PR.

### Title

The PR title follows the same format as a conventional commit message, because it becomes the squash-merge commit message on merge. It is lowercase, imperative mood, 72 characters maximum, no trailing full stop.

```
feat(detection): add LSTM sequence anomaly detection model
fix(cli): handle empty alert list gracefully on startup
docs(design): add information hierarchy rules to UI aesthetics section
```

### Description

The PR description uses this template exactly. Do not add to it, do not remove sections, and do not use emoji anywhere in the description.

```
## What this PR does

[One to three sentences describing the change in plain English. What
problem does it solve, or what capability does it add. No bullet points
here — write a paragraph.]

## Why

[One to two sentences on the motivation. Link to the relevant GitHub
issue using the format: closes #N or relates to #N.]

## How

[A brief explanation of the approach taken. This is where you mention
any non-obvious implementation decisions, trade-offs accepted, or
alternatives considered and rejected. Keep it to the point.]

## Testing

[Describe what you tested and how. Name specific test files or commands
if relevant. If you could not write an automated test, explain why and
describe how you verified the change manually.]

## Checklist

- [ ] Branch is rebased onto latest main
- [ ] All CI checks pass
- [ ] New code has corresponding tests
- [ ] DESIGN.md updated if a data contract or UI pattern changed
- [ ] No print statements, debug logs, or commented-out code left in
- [ ] No secrets, credentials, or dataset files committed
```

### What does not belong in a PR description

Filler phrases like "as per the task" or "as discussed". If context is needed, write it out.

Emoji of any kind. The description is a professional technical record.

Screenshots of terminal output unless the PR is specifically about a UI change, in which case one before/after screenshot pair is acceptable and sufficient.

Apologies or hedging language like "I think this might work" or "not sure if this is the right approach". If you are unsure, raise the question explicitly as a comment on the PR or in the relevant issue before opening the PR.

A list of every file changed. GitHub shows that automatically.

---

## Code review

### As an author

Respond to all review comments before requesting a re-review. If you disagree with a comment, explain why in a reply — do not silently ignore it. Mark comments as resolved only after the concern has been addressed or explicitly acknowledged as won't-fix with a reason.

Do not push new commits to a PR that is under active review without notifying the reviewer. Rebasing mid-review is acceptable but must be communicated.

### As a reviewer

Review the logic and the design, not the style. The linter enforces style. Focus your comments on correctness, edge cases, maintainability, and whether the change aligns with the conventions in DESIGN.md.

Distinguish between blocking feedback and suggestions. A blocking comment must be resolved before merge. A suggestion is optional but worth considering. Mark suggestions explicitly: "suggestion: ..." so the author knows it is not blocking.

Approve only when you are genuinely satisfied, not to be polite. A polite approval that lets a bad change through is more disruptive than a requested change.

---

## Merge strategy

All PRs are squash-merged into main. The squash commit message is the PR title. This keeps the main branch history clean and linear — one commit per feature or fix, all following the conventional commit format.

Force pushing to main is never permitted. Rewriting history on a shared branch is never permitted.

---

## What warrants a separate PR

Changes to DESIGN.md that affect the UI aesthetics section always get their own PR, reviewed by all contributors before any implementation work that depends on those decisions begins.

Any change to a shared data model (Alert, ThreatClassification, ForensicReport, LLMResponse) gets its own PR. Data model changes have wide blast radius and need focused review.

Dependency version bumps get their own PR. Do not bundle a dependency update with feature work.

---

## Commit hygiene

Do not commit directly to main under any circumstance, including hotfixes.

Do not include commented-out code in committed changes. If you are unsure whether something will be needed later, the answer is to delete it and let git history preserve it.

Do not commit print statements used for debugging. Use the project logger.

Do not commit anything in the .gitignore. If you find yourself manually excluding a file type that should be in .gitignore, add it to .gitignore in a separate chore commit first.

Each commit should represent one coherent change. A commit that adds a feature and fixes an unrelated bug is two commits. A commit message that uses "and" to join two independent changes is a sign the commit should be split.
