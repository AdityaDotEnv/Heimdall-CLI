"""Phishing-led credential compromise scenario (issue #118, TG#3).

The scenario exists to be *scored*, so these tests care about the properties
an evaluation depends on: the stages appear in a plausible order, every event
carries ground truth, and the benign lookalikes are really labelled benign.

A scenario whose events are all malicious cannot measure a false-alarm rate —
it can only report how often the system agrees with itself.
"""

from __future__ import annotations

import random

import pytest

from scripts.enterprise_event_generator.events import GROUND_TRUTH_KEY, strip_ground_truth
from scripts.enterprise_event_generator.network import EnterpriseNetwork
from scripts.enterprise_event_generator.scenarios import SCENARIOS

SCENARIO = "phishing-credential"


def run(seed: int = 42):
    net = EnterpriseNetwork(num_hosts=30, rng=random.Random(seed))
    return SCENARIOS[SCENARIO](net, random.Random(seed))


def stages(result) -> list[str]:
    return [e[GROUND_TRUTH_KEY]["stage"] for e in result.events]


@pytest.fixture(scope="module")
def result():
    return run()


# --------------------------------------------------------------------------- #
# Registration                                                                 #
# --------------------------------------------------------------------------- #


class TestRegistration:
    def test_the_scenario_is_in_the_registry(self):
        """`--scenarios phishing-credential` resolves through this."""
        assert SCENARIO in SCENARIOS

    def test_it_reports_its_own_name_and_phases(self, result):
        assert result.name == SCENARIO
        assert "initial-access" in result.attack_phases
        assert "exfiltration" in result.attack_phases


# --------------------------------------------------------------------------- #
# Attack chain ordering                                                        #
# --------------------------------------------------------------------------- #


class TestEventOrdering:
    def test_events_are_chronological(self, result):
        timestamps = [e["timestamp"] for e in result.events]
        assert timestamps == sorted(timestamps)

    def test_the_phish_precedes_the_credential_capture(self, result):
        order = stages(result)
        assert order.index("initial-access") < order.index("credential-access")

    def test_the_credential_capture_precedes_lateral_movement(self, result):
        """A stolen credential has to exist before it can be reused."""
        order = stages(result)
        assert order.index("credential-access") < order.index("lateral-movement")

    def test_exfiltration_is_the_last_malicious_stage(self, result):
        malicious = [s for s in stages(result) if s != "benign-lookalike"]
        assert malicious[-1] == "exfiltration"

    def test_every_required_stage_is_present(self, result):
        present = set(stages(result))
        assert {
            "initial-access", "credential-access", "privilege-escalation",
            "lateral-movement", "collection", "exfiltration",
        } <= present


# --------------------------------------------------------------------------- #
# Ground truth                                                                 #
# --------------------------------------------------------------------------- #


class TestGroundTruth:
    def test_every_event_is_labelled(self, result):
        """An unlabelled event cannot be scored, so it must not exist."""
        assert all(GROUND_TRUTH_KEY in e for e in result.events)

    def test_each_label_names_malicious_and_stage(self, result):
        for event in result.events:
            truth = event[GROUND_TRUTH_KEY]
            assert isinstance(truth["malicious"], bool)
            assert truth["stage"]
            assert truth["scenario"] == SCENARIO

    def test_the_labels_view_lines_up_with_the_events(self, result):
        labels = result.labels
        assert len(labels) == len(result.events)
        assert [lbl["id"] for lbl in labels] == [e["id"] for e in result.events]

    def test_counts_add_up(self, result):
        assert result.malicious_count + result.benign_count == len(result.events)

    def test_ground_truth_can_be_stripped_before_scoring(self, result):
        """A detector must be fed the event, not the answer sheet."""
        clean = strip_ground_truth(result.events[0])
        assert GROUND_TRUTH_KEY not in clean
        assert clean["id"] == result.events[0]["id"]

    def test_the_label_key_is_not_a_wazuh_field(self):
        """Underscore-prefixed so it cannot be mistaken for SIEM data."""
        assert GROUND_TRUTH_KEY.startswith("_")


# --------------------------------------------------------------------------- #
# Benign lookalikes — what makes false-alarm measurement possible              #
# --------------------------------------------------------------------------- #


class TestBenignLookalikes:
    def test_there_are_at_least_three(self, result):
        assert result.benign_count >= 3

    def test_they_are_labelled_benign(self, result):
        lookalikes = [
            e for e in result.events
            if e[GROUND_TRUTH_KEY]["stage"] == "benign-lookalike"
        ]
        assert lookalikes
        assert all(not e[GROUND_TRUTH_KEY]["malicious"] for e in lookalikes)

    def test_each_one_explains_why_it_is_benign(self, result):
        """A reviewer should be able to check the labelling, not take it on trust."""
        for event in result.events:
            truth = event[GROUND_TRUTH_KEY]
            if truth["stage"] == "benign-lookalike":
                assert truth.get("note"), f"{event['rule']['description']} has no justification"

    def test_they_carry_no_attack_technique(self, result):
        """A benign event tagged with ATT&CK would poison the evaluation."""
        for event in result.events:
            if not event[GROUND_TRUTH_KEY]["malicious"]:
                assert "mitre" not in event["rule"]

    def test_one_is_a_new_country_login(self, result):
        """The single signal most likely to cause a false positive here."""
        benign = [e for e in result.events if not e[GROUND_TRUTH_KEY]["malicious"]]
        assert any("new country" in e["rule"]["description"] for e in benign)

    def test_one_is_an_email_with_a_link(self, result):
        benign = [e for e in result.events if not e[GROUND_TRUTH_KEY]["malicious"]]
        assert any("link" in e["rule"]["description"].lower() for e in benign)


# --------------------------------------------------------------------------- #
# ATT&CK coverage                                                              #
# --------------------------------------------------------------------------- #


class TestAttackTechniques:
    def _technique_ids(self, result) -> set[str]:
        return {
            tid
            for event in result.events
            for tid in event["rule"].get("mitre", {}).get("id", [])
        }

    @pytest.mark.parametrize("technique", ["T1566.002", "T1078", "T1021.002", "T1041"])
    def test_the_techniques_the_issue_names_are_present(self, result, technique):
        assert technique in self._technique_ids(result)

    def test_malicious_stages_carry_techniques(self, result):
        tagged = [
            e for e in result.events
            if e[GROUND_TRUTH_KEY]["malicious"] and "mitre" in e["rule"]
        ]
        assert len(tagged) >= 6


# --------------------------------------------------------------------------- #
# Reproducibility                                                              #
# --------------------------------------------------------------------------- #


class TestReproducibility:
    def test_the_same_seed_produces_the_same_run(self):
        """An evaluation that cannot be re-run is not evidence."""
        signature = lambda r: [(e["rule"]["id"], e["rule"]["description"]) for e in r.events]
        assert signature(run(42)) == signature(run(42))

    def test_a_different_seed_produces_a_different_run(self):
        signature = lambda r: [(e["rule"]["id"], e["rule"]["description"]) for e in r.events]
        assert signature(run(42)) != signature(run(7))

    def test_the_stage_shape_is_stable_across_seeds(self):
        """The ordered stages are the scenario's shape; the details vary.

        Not the per-event list: `data_exfiltration` emits a variable number of
        events, so comparing those would assert an implementation detail of a
        helper rather than anything about this scenario.
        """
        def shape(result):
            ordered = []
            for stage in stages(result):
                if not ordered or ordered[-1] != stage:
                    ordered.append(stage)
            return ordered

        assert shape(run(42)) == shape(run(7))


# --------------------------------------------------------------------------- #
# Engine integration                                                           #
# --------------------------------------------------------------------------- #


class TestEngineCounting:
    def test_benign_events_are_not_counted_as_malicious(self, result):
        """The engine assumed every scenario event was an attack, which would
        report a malicious ratio of 1.0 for a stream containing benign ones --
        the exact number a false-alarm evaluation rests on."""
        from scripts.enterprise_event_generator.engine import GROUND_TRUTH_KEY as engine_key

        malicious = sum(
            1 for e in result.events
            if e.get(engine_key, {"malicious": True}).get("malicious", True)
        )
        assert malicious == result.malicious_count
        assert malicious < len(result.events)

    def test_an_unlabelled_scenario_still_counts_as_malicious(self):
        """Other scenarios carry no labels; they must keep working."""
        unlabelled = {"id": "x", "rule": {"id": "1"}}
        assert unlabelled.get(GROUND_TRUTH_KEY, {"malicious": True}).get("malicious", True)
