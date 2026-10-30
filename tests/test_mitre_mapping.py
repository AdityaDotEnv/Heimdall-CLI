"""MITRE ATT&CK mapping (issue #120, TG#5).

Two properties matter more than coverage breadth:

**Nothing is invented.** A binary "anomaly" verdict does not identify a
technique, and the mapping says so instead of guessing one.

**Nothing fabricated survives.** A well-formed but non-existent technique ID
is the shape a language model produces when asked to cite one, and it is more
convincing than a malformed string.
"""

from __future__ import annotations

import pytest

from src.mitre.mapping import (
    CICIDS2017_MAPPING,
    KNOWN_TECHNIQUES,
    NSLKDD_MAPPING,
    TACTIC_NAMES,
    TACTIC_ORDER,
    is_known_technique,
    is_well_formed_technique,
    kill_chain_summary,
    map_detector_class,
    map_wazuh_groups,
    sort_tactics,
    technique_name,
    validate_techniques,
)
from src.models.mitre import MappingBasis, MitreMapping


# --------------------------------------------------------------------------- #
# Detector class mapping                                                       #
# --------------------------------------------------------------------------- #


class TestDetectorClassMapping:
    @pytest.mark.parametrize(
        "attack_class,expected_tactic",
        [("SSH-Patator", "TA0006"), ("PortScan", "TA0007"), ("DDoS", "TA0040"), ("Bot", "TA0011")],
    )
    def test_a_cicids_class_maps_to_its_tactic(self, attack_class, expected_tactic):
        mapping = map_detector_class("cnn_cicids2017", attack_class)
        assert mapping.basis is MappingBasis.DATASET_CLASS
        assert expected_tactic in mapping.tactics

    @pytest.mark.parametrize(
        "attack_class,expected_tactic",
        [("neptune", "TA0040"), ("satan", "TA0007"), ("guess_passwd", "TA0006"), ("buffer_overflow", "TA0004")],
    )
    def test_an_nslkdd_class_maps_to_its_tactic(self, attack_class, expected_tactic):
        mapping = map_detector_class("lstm_nslkdd", attack_class)
        assert mapping.basis is MappingBasis.DATASET_CLASS
        assert expected_tactic in mapping.tactics

    @pytest.mark.parametrize("spelling", ["SSH-Patator", "ssh_patator", "ssh patator", "SSH PATATOR"])
    def test_label_spelling_does_not_change_the_result(self, spelling):
        """Datasets and replays spell the same class several ways."""
        assert map_detector_class("cnn_cicids2017", spelling).tactics == ["TA0006"]

    def test_benign_is_not_applicable_rather_than_unmappable(self, ):
        """'Nothing happened' and 'we could not tell' are different answers."""
        mapping = map_detector_class("cnn_cicids2017", "benign")
        assert mapping.basis is MappingBasis.NOT_APPLICABLE
        assert mapping.is_empty

    @pytest.mark.parametrize("verdict", ["attack", "anomaly", "malicious"])
    def test_a_binary_verdict_refuses_to_name_a_technique(self, verdict):
        """The shipped checkpoints are binary; inventing a technique would be a
        fabrication dressed as a detection."""
        mapping = map_detector_class("cnn_cicids2017", verdict)
        assert mapping.basis is MappingBasis.UNMAPPABLE
        assert mapping.is_empty
        assert "binary verdict" in mapping.reason

    def test_an_unknown_class_says_so(self):
        mapping = map_detector_class("cnn_cicids2017", "SomeNewAttack")
        assert mapping.basis is MappingBasis.UNMAPPABLE
        assert "not a known" in mapping.reason

    def test_an_unknown_model_family_says_so(self):
        mapping = map_detector_class("some_other_model", "whatever")
        assert mapping.basis is MappingBasis.UNMAPPABLE
        assert "no ATT&CK table" in mapping.reason

    def test_every_mapped_class_has_both_tactic_and_technique(self):
        """A tactic with no technique is not an actionable mapping."""
        for table in (CICIDS2017_MAPPING, NSLKDD_MAPPING):
            for attack_class, (tactics, techniques) in table.items():
                if attack_class in ("benign", "normal"):
                    continue
                assert tactics, f"{attack_class} has no tactic"
                assert techniques, f"{attack_class} has no technique"

    def test_every_referenced_technique_is_in_the_known_set(self):
        """A mapping citing an ID the validator would reject is a bug."""
        for table in (CICIDS2017_MAPPING, NSLKDD_MAPPING):
            for attack_class, (_tactics, techniques) in table.items():
                for technique in techniques:
                    assert is_known_technique(technique), f"{attack_class} -> unknown {technique}"

    def test_every_referenced_tactic_is_a_real_tactic(self):
        for table in (CICIDS2017_MAPPING, NSLKDD_MAPPING):
            for attack_class, (tactics, _techniques) in table.items():
                for tactic in tactics:
                    assert tactic in TACTIC_ORDER, f"{attack_class} -> unknown {tactic}"


# --------------------------------------------------------------------------- #
# Wazuh rule-group fallback                                                    #
# --------------------------------------------------------------------------- #


class TestWazuhFallback:
    def test_a_known_group_maps(self):
        mapping = map_wazuh_groups(["authentication_failures"])
        assert mapping.basis is MappingBasis.RULE_GROUP
        assert "T1110" in mapping.techniques

    def test_several_groups_are_merged_without_duplicates(self):
        mapping = map_wazuh_groups(["authentication_failures", "brute_force"])
        assert mapping.techniques.count("T1110") == 1

    def test_an_unmatched_group_says_so(self):
        mapping = map_wazuh_groups(["something_unmapped"])
        assert mapping.basis is MappingBasis.UNMAPPABLE
        assert mapping.is_empty

    def test_no_groups_at_all_is_unmappable(self):
        assert map_wazuh_groups([]).basis is MappingBasis.UNMAPPABLE


# --------------------------------------------------------------------------- #
# Technique validation — the guard's input                                     #
# --------------------------------------------------------------------------- #


class TestTechniqueValidation:
    @pytest.mark.parametrize("value", ["T1110", "T1110.001", "t1021.002"])
    def test_well_formed_ids_are_recognised(self, value):
        assert is_well_formed_technique(value)

    @pytest.mark.parametrize("value", ["T110", "TA0006", "1110", "T1110.1", "", "brute force"])
    def test_malformed_ids_are_rejected(self, value):
        assert not is_well_formed_technique(value)

    def test_a_fabricated_sub_technique_is_rejected(self):
        """T1021 exists, T1021.999 does not -- and this is the shape a model
        invents, so accepting it would wave through the convincing fakes."""
        assert not is_known_technique("T1021.999")
        valid, invalid = validate_techniques(["T1021.002", "T1021.999"])
        assert valid == ["T1021.002"]
        assert invalid == ["T1021.999"]

    def test_a_well_formed_but_nonexistent_id_is_rejected(self):
        assert not is_known_technique("T9999")

    def test_validation_splits_valid_from_invalid(self):
        valid, invalid = validate_techniques(["T1110.001", "T9999", "nonsense", "T1046"])
        assert valid == ["T1110.001", "T1046"]
        assert invalid == ["T9999", "nonsense"]

    def test_validation_normalises_case_and_deduplicates(self):
        valid, _ = validate_techniques(["t1110", "T1110", " T1110 "])
        assert valid == ["T1110"]

    def test_technique_names_are_available_for_display(self):
        assert technique_name("T1110") == "Brute Force"
        assert technique_name("T9999") is None


# --------------------------------------------------------------------------- #
# Guard integration                                                            #
# --------------------------------------------------------------------------- #


class TestGuardRejectsInvalidTechniques:
    """Acceptance criterion: invalid technique IDs are caught by the guard."""

    def _triage(self, techniques):
        from src.models.triage_result import TriageResult, TriageVerdict

        return TriageResult(
            verdict=TriageVerdict.ESCALATE,
            confidence=0.9,
            reasoning_steps=["step"],
            recommended_actions=["action"],
            mitre=MitreMapping(techniques=techniques, basis=MappingBasis.MODEL_CITED),
        )

    def test_invented_ids_are_removed_from_the_result(self):
        from src.reasoning.hallucination_guard import _prune_invalid_techniques

        result = self._triage(["T1110.001", "T1021.999", "T9999"])
        rejected = _prune_invalid_techniques(result)

        assert rejected == ["T1021.999", "T9999"]
        assert result.mitre.techniques == ["T1110.001"]

    def test_rejected_ids_are_kept_as_a_hallucination_signal(self):
        """Dropping them silently would hide a measurable failure mode."""
        from src.reasoning.hallucination_guard import _prune_invalid_techniques

        result = self._triage(["T9999"])
        _prune_invalid_techniques(result)

        assert result.mitre.rejected_techniques == ["T9999"]

    def test_a_wholly_invented_mapping_becomes_unmappable(self):
        from src.reasoning.hallucination_guard import _prune_invalid_techniques

        result = self._triage(["T9999", "T8888"])
        _prune_invalid_techniques(result)

        assert result.mitre.basis is MappingBasis.UNMAPPABLE
        assert result.mitre.is_empty

    def test_a_clean_mapping_is_left_alone(self):
        from src.reasoning.hallucination_guard import _prune_invalid_techniques

        result = self._triage(["T1110.001", "T1046"])
        assert _prune_invalid_techniques(result) == []
        assert result.mitre.techniques == ["T1110.001", "T1046"]


# --------------------------------------------------------------------------- #
# Kill-chain presentation                                                      #
# --------------------------------------------------------------------------- #


class TestKillChainOrder:
    def test_tactics_sort_into_kill_chain_order(self):
        """A reviewer should read the attack in the order it happened, not the
        order the detectors happened to fire."""
        assert sort_tactics(["TA0040", "TA0001", "TA0006"]) == ["TA0001", "TA0006", "TA0040"]

    def test_duplicates_collapse(self):
        assert sort_tactics(["TA0006", "TA0006"]) == ["TA0006"]

    def test_unrecognised_tactics_sort_last_without_crashing(self):
        assert sort_tactics(["TA9999", "TA0001"]) == ["TA0001", "TA9999"]

    def test_the_summary_names_each_tactic(self):
        lines = kill_chain_summary(["TA0008", "TA0001"])
        assert "Initial Access" in lines[0]
        assert "Lateral Movement" in lines[1]

    def test_an_empty_chain_says_so(self):
        assert "no ATT&CK tactics" in kill_chain_summary([])[0]

    def test_every_ordered_tactic_has_a_name(self):
        assert set(TACTIC_ORDER) == set(TACTIC_NAMES)


# --------------------------------------------------------------------------- #
# The mapping model                                                            #
# --------------------------------------------------------------------------- #


class TestMitreMappingModel:
    def test_merging_keeps_the_more_grounded_basis(self):
        grounded = MitreMapping(techniques=["T1110"], basis=MappingBasis.SIEM_TAGGED)
        cited = MitreMapping(techniques=["T1046"], basis=MappingBasis.MODEL_CITED)
        assert grounded.merged_with(cited).basis is MappingBasis.SIEM_TAGGED

    def test_merging_unions_without_duplicates(self):
        a = MitreMapping(tactics=["TA0006"], techniques=["T1110"], basis=MappingBasis.SIEM_TAGGED)
        b = MitreMapping(tactics=["TA0006"], techniques=["T1046"], basis=MappingBasis.RULE_GROUP)
        merged = a.merged_with(b)
        assert merged.tactics == ["TA0006"]
        assert merged.techniques == ["T1110", "T1046"]

    def test_merging_with_an_empty_mapping_is_a_no_op(self):
        grounded = MitreMapping(techniques=["T1110"], basis=MappingBasis.SIEM_TAGGED)
        assert grounded.merged_with(MitreMapping()).techniques == ["T1110"]

    def test_only_lookup_bases_count_as_grounded(self):
        assert MappingBasis.DATASET_CLASS.is_grounded
        assert MappingBasis.SIEM_TAGGED.is_grounded
        assert MappingBasis.RULE_GROUP.is_grounded
        assert not MappingBasis.MODEL_CITED.is_grounded

    def test_an_empty_mapping_summarises_as_its_reason(self):
        mapping = MitreMapping(reason="benign classification carries no technique")
        assert "benign" in mapping.summary()


# --------------------------------------------------------------------------- #
# Navigator export                                                             #
# --------------------------------------------------------------------------- #


class TestNavigatorLayer:
    def _build(self, entries):
        import importlib.util
        from pathlib import Path

        path = Path(__file__).resolve().parents[1] / "scripts" / "export_attack_navigator.py"
        spec = importlib.util.spec_from_file_location("export_attack_navigator", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.build_layer(entries, name="test", description="test")

    def test_the_layer_has_the_fields_navigator_requires(self):
        layer = self._build([("T1110", "dataset_class", "x")])
        for key in ("name", "domain", "techniques", "versions", "gradient"):
            assert key in layer
        assert layer["domain"] == "enterprise-attack"

    def test_a_technique_keeps_its_strongest_basis(self):
        """One grounded sighting must not be diluted by later model-cited ones."""
        layer = self._build([
            ("T1110", "model_cited", "weak"),
            ("T1110", "dataset_class", "strong"),
        ])
        assert len(layer["techniques"]) == 1
        assert layer["techniques"][0]["score"] == 3
        assert layer["techniques"][0]["comment"] == "strong"

    def test_scores_separate_grounded_from_model_cited(self):
        layer = self._build([("T1110", "dataset_class", "a"), ("T1046", "model_cited", "b")])
        scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
        assert scores["T1110"] > scores["T1046"]
