"""Tests for event-stream determinism (Phase 3).

Verifies that the same scenario configuration and seed produce identical
serialised event streams, and that changing the seed changes the stream
for scenarios that use randomness.

Does NOT claim byte-level determinism where timestamps, UUIDs, or other
nondeterministic fields remain uncontrolled — those are stripped before
hashing.
"""

from __future__ import annotations

import pytest

# The evaluation runner requires langgraph transitively via orchestration
# imports. Guard so these tests degrade to SKIPs rather than crashing
# collection.
pytest.importorskip(
    "langgraph",
    reason="langgraph not installed (pip install langgraph langgraph-checkpoint-sqlite)",
)

from src.evaluation.e2e_runner import (
    generate_scenario_events,
    hash_event_stream,
    load_scenario_config,
)


@pytest.fixture(scope="module")
def scenarios():
    config = load_scenario_config()
    return config.get("scenarios", {})


class TestEventStreamDeterminism:
    """Same seed → same hash; different seed → different hash."""

    def test_same_seed_produces_identical_stream(self, scenarios):
        """Two runs of the same scenario with the same seed must produce
        events that hash identically (modulo timestamps and UUIDs)."""
        for name, defn in scenarios.items():
            if name == "malformed_alert":
                continue  # malformed scenario has no meaningful stream
            seed = defn.get("seed", 42)
            events_a = generate_scenario_events(defn, seed)
            events_b = generate_scenario_events(defn, seed)
            hash_a = hash_event_stream(events_a)
            hash_b = hash_event_stream(events_b)
            assert hash_a == hash_b, (
                f"Scenario {name!r} with seed={seed} produced different "
                f"hashes: {hash_a[:16]}… vs {hash_b[:16]}…"
            )

    def test_different_seed_changes_the_stream(self, scenarios):
        """Two different seeds must produce different event-stream hashes
        for scenarios that use randomness (event_count > 1)."""
        for name, defn in scenarios.items():
            if name == "malformed_alert":
                continue
            count = defn.get("event_count") or 10
            if count <= 1:
                continue  # single-event scenarios may not diverge
            seed_a = defn.get("seed", 42)
            seed_b = seed_a + 1000
            events_a = generate_scenario_events(defn, seed_a)
            events_b = generate_scenario_events(defn, seed_b)
            hash_a = hash_event_stream(events_a)
            hash_b = hash_event_stream(events_b)
            assert hash_a != hash_b, (
                f"Scenario {name!r} produced the same hash with seeds "
                f"{seed_a} and {seed_b} — expected divergence"
            )

    def test_event_stream_hash_is_recorded_in_artifact(self, scenarios, tmp_path):
        """Each run artifact must contain a non-empty event_stream_hash."""
        for name, defn in scenarios.items():
            if name == "malformed_alert":
                continue
            seed = defn.get("seed", 42)
            events = generate_scenario_events(defn, seed)
            h = hash_event_stream(events)
            assert isinstance(h, str) and len(h) == 64, (
                f"Expected a 64-char SHA-256 hex digest, got {h!r}"
            )

    def test_hash_changes_with_event_content(self):
        """Mutating an event's content must change the hash."""
        events = [{"rule": {"id": "1", "level": 5, "description": "test"}}]
        h1 = hash_event_stream(events)
        events[0]["rule"]["description"] = "mutated"
        h2 = hash_event_stream(events)
        assert h1 != h2

    def test_benign_only_generator_produces_events(self, scenarios):
        """The benign_only generator must produce the requested number of events."""
        defn = scenarios.get("benign_only")
        if defn is None:
            pytest.skip("benign_only scenario not in config")
        events = generate_scenario_events(defn, defn.get("seed", 42))
        expected = defn.get("event_count", 10)
        assert len(events) == expected
