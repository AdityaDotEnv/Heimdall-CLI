"""Every scenario must carry ground truth (issue #119, TG#4).

This is a regression guard for a bug that cost a full evaluation run: only the
phishing scenario labelled its events, so the APT and ransomware streams read as
entirely benign and the comparison harness reported a recall of zero for both
arms. The failure looked like a detection problem and was a labelling problem.

An unlabelled scenario is unscoreable, and it fails silently rather than loudly,
which is the worst combination. So: assert the labels exist.
"""

from __future__ import annotations

import random

import pytest

from scripts.enterprise_event_generator.events import GROUND_TRUTH_KEY
from scripts.enterprise_event_generator.network import EnterpriseNetwork
from scripts.enterprise_event_generator.scenarios import SCENARIOS


def run(name: str, seed: int = 7):
    rng = random.Random(seed)
    net = EnterpriseNetwork(num_hosts=25, rng=rng)
    return SCENARIOS[name](net, rng)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_event_carries_ground_truth(name):
    result = run(name)
    unlabelled = [e for e in result.events if GROUND_TRUTH_KEY not in e]
    assert not unlabelled, (
        f"{len(unlabelled)} of {len(result.events)} events in {name!r} have no "
        f"{GROUND_TRUTH_KEY!r}; they would be scored as benign"
    )


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_attack_scenario_has_malicious_events(name):
    """An attack scenario with no malicious events cannot be detected at all."""
    result = run(name)
    assert result.malicious_count > 0


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_labels_name_their_own_scenario(name):
    """A label's scenario field is what the harness groups incidents by."""
    result = run(name)
    scenarios = {
        e[GROUND_TRUTH_KEY].get("scenario")
        for e in result.events
        if e[GROUND_TRUTH_KEY].get("malicious")
    }
    assert scenarios == {name}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_malicious_event_names_a_stage(name):
    result = run(name)
    for event in result.events:
        truth = event[GROUND_TRUTH_KEY]
        if truth.get("malicious"):
            assert truth.get("stage"), f"malicious event in {name!r} has no stage"


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_labels_view_matches_the_events(name):
    """``ScenarioResult.labels`` is what an evaluator reads instead of the events."""
    result = run(name)
    labels = result.labels
    assert len(labels) == len(result.events)
    assert [entry["id"] for entry in labels] == [e.get("id") for e in result.events]


def test_scenarios_are_reproducible_for_a_seed():
    """Mean and standard deviation over seeds are meaningless without this."""
    first, second = run("apt-intrusion", seed=11), run("apt-intrusion", seed=11)
    assert [e["rule"]["id"] for e in first.events] == [e["rule"]["id"] for e in second.events]
    assert first.malicious_count == second.malicious_count
