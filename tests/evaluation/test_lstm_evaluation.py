"""Regression checks for the authoritative LSTM evaluation (issue #112).

These tests verify evaluation *correctness and reproducibility*: that the
config, dataset, checkpoint and result artifact agree with one another and that
the artifact is well-formed. They deliberately assert nothing about how good
the metrics are. A performance floor here would convert a measurement into a
target, and the next person to miss it would be tempted to tune the test
instead of the model.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

# scripts/eval_lstm.py imports pandas unconditionally at the top level.
# pandas is a declared required dependency (requirements.txt) but is not
# installed in this environment.  importorskip here gives a clear SKIP reason
# rather than a collection-killing ImportError that would block the rest of
# the suite.  numpy IS installed and is imported directly by eval_lstm.py;
# no guard is needed for it.
pytest.importorskip("pandas", reason="pandas not installed: pip install pandas pyarrow")

ROOT = Path(__file__).resolve().parents[2]

from scripts.eval_lstm import (  # noqa: E402
    REQUIRED_LATENCY_KEYS,
    REQUIRED_METRIC_KEYS,
    is_lfs_pointer,
    load_config,
    resolve_path,
    validate_artifact,
)

CONFIG_PATH = ROOT / "configs/lstm_eval.yaml"


@pytest.fixture(scope="module")
def config() -> dict:
    return load_config(CONFIG_PATH)


@pytest.fixture(scope="module")
def artifact(config: dict) -> dict:
    path = resolve_path(config["evaluation"]["output_path"])
    if not path.is_file():
        pytest.skip(f"Run `python scripts/eval_lstm.py --config {CONFIG_PATH.name}` first: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Configuration                                                                #
# --------------------------------------------------------------------------- #


def test_config_loads_and_declares_a_consistent_feature_schema(config: dict) -> None:
    schema = config["dataset"]["feature_schema"]
    columns = schema["columns"]
    assert len(columns) == len(set(columns)), "feature schema contains duplicate columns"
    assert len(columns) == schema["expected_feature_count"]
    assert len(columns) == config["model"]["architecture"]["expected_features"]
    assert set(schema["categorical_columns"]).issubset(columns)


def test_feature_schema_matches_the_runtime_feature_pipeline(config: dict) -> None:
    """Evaluation and inference must agree on feature identity and order."""
    from src.detection.feature_extraction import NSL_KDD_FEATURE_NAMES

    assert config["dataset"]["feature_schema"]["columns"] == list(NSL_KDD_FEATURE_NAMES)


def test_window_and_stride_configuration_is_valid(config: dict) -> None:
    sequence = config["dataset"]["sequence"]
    assert sequence["window_size"] >= 1
    assert sequence["window_stride"] >= 1
    assert sequence["min_events_for_inference"] >= sequence["window_size"]
    assert sequence["label_strategy"] == "last_event"
    assert sequence["allow_windows_across_split_boundaries"] is False


def test_label_mapping_is_declared_and_binary(config: dict) -> None:
    mapping = config["dataset"]["label_mapping"]
    assert mapping["strategy"] in {"binary_from_attack_name", "already_binary"}
    assert {mapping["negative_label"], mapping["positive_label"]} == {0, 1}


def test_config_rejects_boundary_crossing_windows(tmp_path: Path) -> None:
    """The leakage guard must be enforced by the loader, not just documented."""
    import yaml

    raw = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    raw["dataset"]["sequence"]["allow_windows_across_split_boundaries"] = True
    broken = tmp_path / "leaky.yaml"
    broken.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(Exception, match="boundary-crossing"):
        load_config(broken)


# --------------------------------------------------------------------------- #
# Dataset and model artifacts                                                  #
# --------------------------------------------------------------------------- #


def test_configured_dataset_is_available_with_the_expected_shape(config: dict) -> None:
    import pandas as pd

    dataset = config["dataset"]
    path = resolve_path(dataset["input_path"])
    if not path.is_file():
        pytest.skip(f"Evaluation corpus not present in this checkout: {path}")

    columns = dataset["feature_schema"]["columns"]
    frame = pd.read_csv(path, header=None, nrows=50)
    # 41 features + label, with NSL-KDD's optional trailing difficulty column.
    assert frame.shape[1] in {len(columns) + 1, len(columns) + 2}
    assert len(frame) >= 1


def test_label_mapping_produces_both_classes(config: dict) -> None:
    import pandas as pd

    from scripts.eval_lstm import apply_label_mapping

    path = resolve_path(config["dataset"]["input_path"])
    if not path.is_file():
        pytest.skip(f"Evaluation corpus not present in this checkout: {path}")

    columns = config["dataset"]["feature_schema"]["columns"]
    label_column = config["dataset"]["label_column"]
    frame = pd.read_csv(path, header=None, nrows=500)
    names = columns + [label_column, "difficulty"]
    frame.columns = names[: frame.shape[1]]

    mapped = apply_label_mapping(frame, config)
    assert set(mapped[label_column].unique()).issubset({0, 1})
    assert mapped[label_column].nunique() == 2, "sample should contain both benign and attack rows"


@pytest.mark.lstm_model
def test_model_artifacts_are_present_and_self_consistent(config: dict) -> None:
    checkpoint = resolve_path(config["model"]["checkpoint"])
    feature_config_path = resolve_path(config["model"]["feature_config"])
    if not checkpoint.is_file() or not feature_config_path.is_file():
        pytest.skip("LSTM model artifacts are not present in this checkout")

    feature_config = json.loads(feature_config_path.read_text(encoding="utf-8"))
    sequence = config["dataset"]["sequence"]
    assert feature_config["n_features"] == len(config["dataset"]["feature_schema"]["columns"])
    assert feature_config["window_size"] == sequence["window_size"]
    assert feature_config["feature_names"] == config["dataset"]["feature_schema"]["columns"]

    if config["preprocessing"]["transform"] == "production_artifacts":
        for key in ("scaler", "label_encoders"):
            assert resolve_path(config["preprocessing"][key]).is_file(), f"missing {key} artifact"


@pytest.mark.lstm_model
def test_preprocessing_artifacts_match_the_declared_feature_count(config: dict) -> None:
    if config["preprocessing"]["transform"] != "production_artifacts":
        pytest.skip("Config does not use the production transform")
    scaler_path = resolve_path(config["preprocessing"]["scaler"])
    if not scaler_path.is_file():
        pytest.skip("Scaler artifact not present in this checkout")

    from src.detection.preprocessing import load_artifacts

    scaler, encoders, _feature_config, _threshold = load_artifacts(scaler_path.parent)
    assert scaler.n_features_in_ == len(config["dataset"]["feature_schema"]["columns"])
    assert set(encoders) == set(config["dataset"]["feature_schema"]["categorical_columns"])


# --------------------------------------------------------------------------- #
# Windowing                                                                    #
# --------------------------------------------------------------------------- #


def test_windows_never_span_a_partition_boundary() -> None:
    """A window must be built from rows of one partition only."""
    import numpy as np

    from scripts.eval_lstm import make_windows

    matrix = np.arange(40, dtype=np.float32).reshape(20, 2)
    labels = np.zeros(20, dtype=np.int64)
    first = np.arange(0, 10)
    second = np.arange(10, 20)

    windows_a, targets_a = make_windows(matrix, labels, first, window_size=5, stride=1)
    windows_b, _ = make_windows(matrix, labels, second, window_size=5, stride=1)

    assert len(targets_a) == 6  # 10 rows, window 5, stride 1
    assert windows_a.shape[1:] == (5, 2)
    assert windows_a.max() < matrix[10].min(), "partition A leaked rows from partition B"
    assert windows_b.min() >= matrix[10].min(), "partition B leaked rows from partition A"


def test_windowing_respects_stride_and_last_event_labels() -> None:
    import numpy as np

    from scripts.eval_lstm import make_windows

    matrix = np.arange(20, dtype=np.float32).reshape(10, 2)
    labels = np.array([0, 0, 0, 1, 0, 0, 1, 0, 0, 1], dtype=np.int64)
    indices = np.arange(10)

    _windows, targets = make_windows(matrix, labels, indices, window_size=4, stride=2)
    # starts 0,2,4,6 -> last events at rows 3,5,7,9
    assert targets.tolist() == [1, 0, 0, 1]


def test_short_partitions_produce_no_windows() -> None:
    import numpy as np

    from scripts.eval_lstm import make_windows

    matrix = np.zeros((3, 2), dtype=np.float32)
    labels = np.zeros(3, dtype=np.int64)
    windows, targets = make_windows(matrix, labels, np.arange(3), window_size=20, stride=1)
    assert len(windows) == 0 and len(targets) == 0


# --------------------------------------------------------------------------- #
# Result artifact                                                              #
# --------------------------------------------------------------------------- #


def test_artifact_passes_the_same_gate_the_generator_applies(artifact: dict, config: dict) -> None:
    assert validate_artifact(artifact, config) == []
    assert artifact["validation"]["passed"] is True
    assert artifact["validation"]["problems"] == []


def test_artifact_reports_every_required_metric(artifact: dict) -> None:
    metrics = artifact["metrics"]
    for key in REQUIRED_METRIC_KEYS:
        assert key in metrics, f"missing metric {key}"
        assert math.isfinite(float(metrics[key])), f"metric {key} is NaN or infinite"
        assert 0.0 <= float(metrics[key]) <= 1.0
    assert set(metrics["confusion_matrix"]) == {"TP", "TN", "FP", "FN"}
    assert sum(metrics["confusion_matrix"].values()) == metrics["evaluation_sequence_count"]


def test_artifact_reports_latency_percentiles(artifact: dict) -> None:
    latency = artifact["latency"]
    for key in REQUIRED_LATENCY_KEYS:
        assert key in latency
        assert math.isfinite(float(latency[key])) and float(latency[key]) >= 0.0
    if latency["latency_sample_size"]:
        assert latency["p50_latency_ms"] <= latency["p95_latency_ms"]
        assert latency["min_latency_ms"] <= latency["p50_latency_ms"]
        assert latency["p95_latency_ms"] <= latency["max_latency_ms"]


def test_artifact_contains_no_nan_values(artifact: dict) -> None:
    """json.dumps(allow_nan=False) is the generator's guard; verify it held."""

    def walk(node: object, path: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{path}[{index}]")
        elif isinstance(node, float):
            assert math.isfinite(node), f"non-finite value at {path}"

    walk(artifact)


def test_artifact_is_traceable_to_its_inputs(artifact: dict, config: dict) -> None:
    """Every metric must be attributable to a dataset, model, config and commit."""
    metadata = artifact["metadata"]
    for key in (
        "dataset_name",
        "dataset_version",
        "dataset_path",
        "dataset_sha256",
        "checkpoint_path",
        "checkpoint_sha256",
        "config_path",
        "config_sha256",
        "evaluation_script",
        "evaluation_script_sha256",
        "reproduction_command",
        "random_seed",
    ):
        assert metadata.get(key), f"missing provenance field {key}"

    assert metadata["repository"]["commit"], "artifact must record the repository commit"
    assert metadata["random_seed"] == config["evaluation"]["random_seed"]
    assert metadata["window_size"] == config["dataset"]["sequence"]["window_size"]
    assert metadata["window_stride"] == config["dataset"]["sequence"]["window_stride"]
    assert metadata["feature_columns"] == config["dataset"]["feature_schema"]["columns"]
    assert metadata["sequence_shape"] == [
        config["dataset"]["sequence"]["window_size"],
        len(config["dataset"]["feature_schema"]["columns"]),
    ]
    assert metadata["windows_cross_split_boundaries"] is False


def test_artifact_claim_scope_matches_the_evidence(artifact: dict) -> None:
    """A benchmark run must not be labelled as temporal evidence."""
    assert artifact["evaluation_mode"] in {
        "nsl_kdd_benchmark_only",
        "chronological_temporal_holdout",
    }
    if artifact["evaluation_mode"] == "nsl_kdd_benchmark_only":
        assert artifact["claim_scope"] == "benchmark_only"
        assert artifact["metadata"]["split_boundaries"].get("note")
        assert "does not demonstrate temporal" in artifact["claim_statement"]
    else:
        assert artifact["claim_scope"] == "temporal_holdout_on_supplied_timestamped_data"
        assert artifact["metadata"]["partition_sequences"].get("train")


def test_artifact_checkpoint_hash_matches_the_checked_in_model(artifact: dict) -> None:
    """Catches an artifact left stale by a checkpoint update.

    The checkpoint is stored in Git LFS. A checkout without LFS (CI uses
    `lfs: false`) leaves a pointer stub whose hash is unrelated to the model,
    so there is nothing meaningful to compare and the check is skipped.
    """
    from scripts.eval_lstm import sha256_file

    checkpoint = resolve_path(artifact["metadata"]["checkpoint_path"])
    if not checkpoint.is_file():
        pytest.skip("Checkpoint not present in this checkout")
    if is_lfs_pointer(checkpoint):
        pytest.skip("Checkpoint is an unfetched Git LFS pointer; run `git lfs pull` to verify")
    assert sha256_file(checkpoint) == artifact["metadata"]["checkpoint_sha256"], (
        "the checkpoint on disk differs from the one the artifact was generated from; "
        "re-run scripts/eval_lstm.py"
    )


def test_lfs_pointer_detection(tmp_path: Path) -> None:
    """The LFS guard must not mistake a real binary for a pointer, or vice versa."""
    pointer = tmp_path / "pointer.keras"
    pointer.write_bytes(
        b"version https://git-lfs.github.com/spec/v1\n"
        b"oid sha256:0000000000000000000000000000000000000000000000000000000000000000\n"
        b"size 521091\n"
    )
    real = tmp_path / "real.keras"
    real.write_bytes(b"PK\x03\x04\x14\x00\x00\x00")  # zip magic, as a .keras file begins

    assert is_lfs_pointer(pointer) is True
    assert is_lfs_pointer(real) is False
    assert is_lfs_pointer(tmp_path / "missing.keras") is False


# --------------------------------------------------------------------------- #
# Chronological split                                                          #
# --------------------------------------------------------------------------- #


def _timestamped_config(config: dict) -> dict:
    """Copy of the real config pointed at a timestamp column."""
    import copy

    temporal = copy.deepcopy(config)
    temporal["dataset"]["timestamp_column"] = "event_time"
    return temporal


def test_chronological_split_orders_partitions_in_time(config: dict) -> None:
    """Earlier events train, middle validate, later events test."""
    import pandas as pd

    from scripts.eval_lstm import partition_indices

    # Deliberately shuffled so the split must sort rather than trust row order.
    times = pd.date_range("2026-01-01", periods=100, freq="min", tz="UTC")
    frame = pd.DataFrame({"event_time": times, "label": 0}).sample(frac=1.0, random_state=7)
    frame = frame.reset_index(drop=True)

    partitions, mode, boundaries = partition_indices(frame, _timestamped_config(config))

    assert mode == "chronological_temporal_holdout"
    assert [len(partitions[name]) for name in ("train", "validation", "test")] == [70, 15, 15]

    ordered = frame["event_time"].to_numpy()
    train_times = ordered[partitions["train"]]
    validation_times = ordered[partitions["validation"]]
    test_times = ordered[partitions["test"]]

    assert train_times.max() < validation_times.min(), "train overlaps validation in time"
    assert validation_times.max() < test_times.min(), "validation overlaps test in time"
    assert (train_times[:-1] <= train_times[1:]).all(), "train partition is not time-ordered"
    assert boundaries["train_start"] and boundaries["test_end"]


def test_chronological_partitions_are_disjoint(config: dict) -> None:
    import pandas as pd

    from scripts.eval_lstm import partition_indices

    times = pd.date_range("2026-01-01", periods=60, freq="min", tz="UTC")
    frame = pd.DataFrame({"event_time": times, "label": 1})
    partitions, _mode, _boundaries = partition_indices(frame, _timestamped_config(config))

    seen: set[int] = set()
    for indices in partitions.values():
        current = {int(i) for i in indices}
        assert not (seen & current), "partitions share rows"
        seen |= current
    assert len(seen) == len(frame), "split dropped or duplicated rows"


def test_unparseable_timestamps_are_rejected(config: dict) -> None:
    import pandas as pd

    from scripts.eval_lstm import EvaluationError, partition_indices

    frame = pd.DataFrame({"event_time": ["2026-01-01", "not-a-timestamp"], "label": [0, 1]})
    with pytest.raises(EvaluationError, match="missing or unparseable"):
        partition_indices(frame, _timestamped_config(config))


def test_timestampless_non_nslkdd_corpus_cannot_silently_fall_back(config: dict) -> None:
    """Only the explicitly configured NSL-KDD benchmark may run without timestamps."""
    import copy

    import pandas as pd

    from scripts.eval_lstm import EvaluationError, partition_indices

    other = copy.deepcopy(config)
    other["dataset"]["name"] = "Some-Deployment-Telemetry"
    other["dataset"]["timestamp_column"] = None

    with pytest.raises(EvaluationError, match="permitted only for"):
        partition_indices(pd.DataFrame({"label": [0, 1, 0]}), other)


def test_nslkdd_fallback_is_marked_benchmark_only(config: dict) -> None:
    import pandas as pd

    from scripts.eval_lstm import partition_indices

    partitions, mode, boundaries = partition_indices(pd.DataFrame({"label": [0, 1, 0]}), config)
    assert mode == "nsl_kdd_benchmark_only"
    assert set(partitions) == {"test"}
    assert "no timestamps" in boundaries["note"]
