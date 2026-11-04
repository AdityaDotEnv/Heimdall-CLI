"""Every number in the challenge notes traces to an artifact (issue #124, TG#9).

The acceptance criterion is that every number in the business-value note traces
to a measured result or a stated assumption. Gate 4
(``tests/evaluation/test_ci_gates.py``) checks registered claims against their
artifacts, but it *skips* a claim whose artifact is absent -- reasonable for the
light fixture suite, and not good enough here: a missing `results/comparison.json`
would make every business-value claim silently unverified while the suite stayed
green.

So these tests assert the challenge claims specifically cannot skip, and that
the notes do not quietly lose the unfavourable ones.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "configs" / "doc_claim_registry.yaml"
NOTES = ROOT / "docs" / "challenge"

#: Claims introduced for the challenge notes. Prefix-matched so adding one does
#: not require editing this list, while a rename is caught by the count check.
CHALLENGE_PREFIXES = ("COMPARISON-", "ROBUSTNESS-")


def load_claims() -> list[dict]:
    registry = yaml.safe_load(REGISTRY.read_text(encoding="utf-8"))
    return list(registry.get("claims", []))


def challenge_claims() -> list[dict]:
    return [
        claim for claim in load_claims()
        if str(claim.get("id", "")).startswith(CHALLENGE_PREFIXES)
    ]


def dig(data: dict, path: str) -> float:
    target = data
    for part in path.split("."):
        target = target[part]
    return float(target)


# ── The notes exist and are each about one page ─────────────────────────────


@pytest.mark.parametrize(
    "name", ["adversarial-robustness.md", "ai-governance.md", "business-value.md"]
)
def test_each_note_exists(name):
    """Acceptance criterion: all three notes are in docs/challenge/."""
    path = NOTES / name
    assert path.is_file(), f"missing {path}"
    assert path.read_text(encoding="utf-8").strip(), f"{name} is empty"


# ── Claims are registered and verifiable ────────────────────────────────────


def test_challenge_claims_are_registered():
    claims = challenge_claims()
    assert len(claims) >= 10, f"only {len(claims)} challenge claims registered"


def test_claim_ids_are_unique():
    ids = [claim["id"] for claim in load_claims()]
    assert len(ids) == len(set(ids)), "duplicate claim ids"


@pytest.mark.parametrize("claim", challenge_claims(), ids=lambda c: c["id"])
def test_every_challenge_claim_resolves_against_its_artifact(claim):
    """Not skippable. A missing artifact is a failure, not a pass.

    This is the difference between "the number matches" and "nobody checked".
    """
    artifact = ROOT / claim["artifact"]
    assert artifact.is_file(), (
        f"{claim['id']} points at {claim['artifact']}, which does not exist. "
        "Regenerate it rather than deleting the claim."
    )

    data = json.loads(artifact.read_text(encoding="utf-8"))
    try:
        observed = dig(data, claim["metric_path"])
    except (KeyError, TypeError) as exc:
        pytest.fail(
            f"{claim['id']}: metric_path {claim['metric_path']!r} does not resolve "
            f"in {claim['artifact']} ({exc})"
        )

    expected = float(claim["expected_value"])
    tolerance = float(claim.get("tolerance", 1e-4))
    assert math.isclose(observed, expected, abs_tol=tolerance), (
        f"{claim['id']}: the note says {expected}, the artifact says {observed}"
    )


@pytest.mark.parametrize("claim", challenge_claims(), ids=lambda c: c["id"])
def test_every_challenge_claim_names_its_note(claim):
    """A claim nobody cites is a claim nobody maintains."""
    doc = ROOT / claim["doc"]
    assert doc.is_file(), f"{claim['id']} cites {claim['doc']}, which does not exist"
    assert str(claim["doc"]).startswith("docs/challenge/")


@pytest.mark.parametrize("claim", challenge_claims(), ids=lambda c: c["id"])
def test_synthetic_claims_say_so(claim):
    """These come from generated streams, so none may claim a benchmark tier."""
    assert claim.get("evidence_tier") == "synthetic", (
        f"{claim['id']} is tiered {claim.get('evidence_tier')!r}; the challenge results "
        "come from generated scenario streams, not live telemetry"
    )


@pytest.mark.parametrize("claim", challenge_claims(), ids=lambda c: c["id"])
def test_partial_claims_carry_a_qualification(claim):
    """A claim that is not fully verified must say what is missing."""
    if claim.get("status") != "verified":
        assert claim.get("qualification"), (
            f"{claim['id']} is {claim.get('status')!r} with no qualification"
        )


# ── The unfavourable results stay in the note ───────────────────────────────


def test_the_unfavourable_results_are_registered():
    """The regressions must be as hard to drop as the wins.

    Registering only the favourable numbers would let the note become a sales
    sheet one edit at a time, with the test suite still green.
    """
    ids = {claim["id"] for claim in challenge_claims()}
    for required in (
        "COMPARISON-PHISHING-MTTD-SLOWER",
        "COMPARISON-RANSOMWARE-STEPS-WORSE",
        "COMPARISON-BENIGN-FALSE-CASES",
    ):
        assert required in ids, f"{required} must stay registered"


def test_the_note_states_the_regressions():
    text = (NOTES / "business-value.md").read_text(encoding="utf-8")
    assert "not a uniform win" in text
    assert "slower" in text.lower()
    assert "worse" in text.lower()


def test_the_note_labels_results_as_synthetic():
    text = (NOTES / "business-value.md").read_text(encoding="utf-8")
    assert "synthetic-data results" in text
    assert "not predict field performance" in text


def test_the_note_states_its_derivation_assumption():
    """The analyst-hours table rests on one assumption; it must be visible."""
    text = (NOTES / "business-value.md").read_text(encoding="utf-8")
    assert "Assumption." in text
    assert "240 seconds" in text


def test_the_note_declines_to_invent_a_cost_figure():
    """No dollar number, because token volume was never measured."""
    text = (NOTES / "business-value.md").read_text(encoding="utf-8")
    assert "No dollar figure is given" in text
    assert "has not been measured" in text


def test_mttr_is_not_claimed():
    """MTTR is at parity for a known reason, and the note must not claim it."""
    text = (NOTES / "business-value.md").read_text(encoding="utf-8")
    assert "MTTR is unchanged" in text
    assert "understates" in text


# ── The architecture document does not claim unbuilt features ───────────────


def test_architecture_lists_what_is_not_built():
    """Acceptance criterion: no planned-but-unbuilt feature presented as built."""
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    assert "### Not built, and not claimed" in text
    for gap in ("Role-based access control", "Live Wazuh active response"):
        assert gap in text, f"the gap list must mention {gap!r}"


def test_architecture_no_longer_denies_having_response_actions():
    """It said 'No active response capability'; that stopped being true at #116."""
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    assert "No active response capability" not in text


def test_architecture_links_the_challenge_notes():
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    for name in ("adversarial-robustness.md", "ai-governance.md", "business-value.md"):
        assert name in text
