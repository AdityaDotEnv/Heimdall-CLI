"""Benchmark v2 construction, labeling independence, splits and freeze (issue #135)."""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path

import pytest

from src.evaluation.triage import benchmark as bm
from src.evaluation.triage.playbook import LABELS, cohens_kappa, label, validate_facts

ROOT = Path(__file__).parents[3]
BENCH = ROOT / "fixtures" / "datasets" / "triage_benchmark_v2"
V1 = ROOT / "fixtures" / "datasets" / "triage_eval_100.json"


@pytest.fixture(scope="module")
def splits():
    return {split: bm.load_split(BENCH, split) for split in ("dev", "heldout")}


class TestPlaybook:
    @pytest.mark.parametrize(
        ("facts", "expected"),
        [
            (dict(activity="malicious", outcome="succeeded", authorized=False, evidence="missing"), ("insufficient_data", "R1")),
            (dict(activity="malicious", outcome="succeeded", authorized=False, evidence="sufficient"), ("escalate", "R2")),
            (dict(activity="malicious", outcome="unknown", authorized=None, evidence="sufficient"), ("escalate", "R3")),
            (dict(activity="malicious", outcome="blocked", authorized=False, evidence="partial"), ("monitor", "R4")),
            (dict(activity="benign", outcome="none", authorized=True, evidence="partial"), ("benign", "R5")),
            (dict(activity="benign", outcome="none", authorized=None, evidence="sufficient"), ("benign", "R6")),
            (dict(activity="undetermined", outcome="unknown", authorized=None, evidence="partial"), ("insufficient_data", "R7")),
            (dict(activity="undetermined", outcome="none", authorized=None, evidence="sufficient"), ("monitor", "R8")),
            (dict(activity="benign", outcome="unknown", authorized=False, evidence="sufficient"), ("monitor", "R9")),
        ],
    )
    def test_rules(self, facts, expected) -> None:
        assert label(facts) == expected

    def test_contradictory_or_incomplete_facts_rejected(self) -> None:
        with pytest.raises(ValueError):
            label(dict(activity="malicious", outcome="none", authorized=False, evidence="sufficient"))
        with pytest.raises(ValueError):
            validate_facts({"activity": "malicious"})
        with pytest.raises(ValueError):
            validate_facts(dict(activity="evil", outcome="none", authorized=None, evidence="sufficient"))

    def test_cohens_kappa(self) -> None:
        assert cohens_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
        assert cohens_kappa(["a", "a", "b", "b"], ["a", "b", "a", "b"]) == pytest.approx(0.0)
        assert -1.0 <= cohens_kappa(["a", "b", "c"], ["c", "a", "b"]) < 0
        with pytest.raises(ValueError):
            cohens_kappa(["a"], [])


class TestBenchmark:
    def test_files_are_a_deterministic_build(self) -> None:
        fresh = bm.build_benchmark(bm.DEFAULT_SEED)
        for split, cases in fresh.items():
            on_disk = json.loads((BENCH / f"{split}.json").read_text())["cases"]
            assert on_disk == json.loads(json.dumps(cases))

    def test_labels_come_from_the_playbook(self, splits) -> None:
        for cases in splits.values():
            for case in cases:
                assert (case["expected_label"], case["playbook_rule"]) == label(case["facts"])

    def test_systems_never_see_facts_or_labels(self, splits) -> None:
        from src.evaluation.triage.runner import case_inputs

        for case in splits["dev"] + splits["heldout"]:
            alert, context, logs = case_inputs(case)
            shown = json.dumps(alert.model_dump(mode="json")) + context.summary_text + " ".join(logs)
            for hidden in ("expected_label", "playbook_rule", '"activity"', '"evidence"', '"authorized"', "R1", "R5"):
                assert hidden not in shown, (case["case_id"], hidden)

    def test_family_disjoint_splits(self, splits) -> None:
        dev = {c["family"] for c in splits["dev"]}
        held = {c["family"] for c in splits["heldout"]}
        assert dev == set(bm.DEV_FAMILIES) and held == set(bm.HELDOUT_FAMILIES)
        assert not dev & held
        assert len(dev) >= 5 and len(held) >= 5

    def test_every_label_in_every_split(self, splits) -> None:
        for cases in splits.values():
            counts = Counter(c["expected_label"] for c in cases)
            assert set(counts) == set(LABELS)
            assert min(counts.values()) >= 10

    def test_rule_id_does_not_determine_label(self, splits) -> None:
        """v2 defeats the v1 shortcut: within families the same rule maps to several labels."""
        for cases in splits.values():
            by_rule: dict[str, set[str]] = {}
            for c in cases:
                by_rule.setdefault(c["alert"]["rule_id"], set()).add(c["expected_label"])
            ambiguous = sum(len(c) for rule, c in by_rule.items() if len(by_rule[rule]) > 1)
            assert sum(1 for c in cases if len(by_rule[c["alert"]["rule_id"]]) > 1) / len(cases) >= 0.7, ambiguous
        # A rule-id lookup fitted on dev does poorly on held-out.
        lookup: dict[str, Counter] = {}
        for c in splits["dev"]:
            lookup.setdefault(c["alert"]["rule_id"], Counter())[c["expected_label"]] += 1
        hits = sum(
            1 for c in splits["heldout"]
            if c["alert"]["rule_id"] in lookup and lookup[c["alert"]["rule_id"]].most_common(1)[0][0] == c["expected_label"]
        )
        assert hits / len(splits["heldout"]) < 0.5

    def test_required_scenario_types_present(self, splits) -> None:
        tags = Counter(t for cases in splits.values() for c in cases for t in c["tags"])
        for required in ("lookalike", "confirmed_malicious", "ambiguous", "insufficient_evidence",
                         "partial_telemetry", "conflict_ml_llm", "unknown_rule", "unseen_combination", "multi_event"):
            assert tags[required] > 0, required

    def test_v1_benchmark_is_trivially_separable(self) -> None:
        """Documented limitation: v1's rule IDs map one-to-one onto labels."""
        entries = json.loads(V1.read_text())["alerts"]
        by_rule: dict[str, set[str]] = {}
        for e in entries:
            by_rule.setdefault(e["alert"]["rule_id"], set()).add(e["ground_truth_verdict"])
        assert all(len(v) == 1 for v in by_rule.values())
        assert len(by_rule) == 4


class TestManifestAndFreeze:
    def test_manifest_records_version_ids_labels_seed_hashes(self, splits) -> None:
        manifest = json.loads((BENCH / "manifest.json").read_text())
        assert manifest["benchmark_version"] == bm.BENCHMARK_VERSION
        assert manifest["seed"] == bm.DEFAULT_SEED
        assert manifest["heldout_frozen"] is True
        for split in ("dev", "heldout"):
            assert manifest["files"][f"{split}.json"]["sha256"] == bm.sha256_bytes((BENCH / f"{split}.json").read_bytes())
        ids = {s["case_id"]: s["label"] for s in manifest["scenarios"]}
        assert ids == {c["case_id"]: c["expected_label"] for cases in splits.values() for c in cases}
        assert manifest["independent_labeling"]["cohens_kappa"] is None
        assert "No independent second labeling" in manifest["independent_labeling"]["limitation"]

    def test_tampered_heldout_is_refused(self, tmp_path) -> None:
        shutil.copytree(BENCH, tmp_path / "b")
        path = tmp_path / "b" / "heldout.json"
        data = json.loads(path.read_text())
        data["cases"][0]["expected_label"] = "benign"
        path.write_text(json.dumps(data))
        with pytest.raises(bm.FrozenBenchmarkError):
            bm.load_split(tmp_path / "b", "heldout", verify=False)

    def test_builder_refuses_to_change_frozen_heldout(self, tmp_path) -> None:
        bm.write_benchmark(tmp_path, seed=bm.DEFAULT_SEED)
        with pytest.raises(bm.FrozenBenchmarkError):
            bm.write_benchmark(tmp_path, seed=bm.DEFAULT_SEED + 1)
        bm.write_benchmark(tmp_path, seed=bm.DEFAULT_SEED + 1, unfreeze=True)  # deliberate new version
        bm.write_benchmark(tmp_path, seed=bm.DEFAULT_SEED + 1)  # same build is fine
