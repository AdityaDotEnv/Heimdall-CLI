"""Regression checks for the LSTM evaluation config and authoritative artifact."""

from __future__ import annotations

import json
import math
import sys
import unittest
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.eval_lstm import load_config, resolve_path  # noqa: E402


class LSTMEvaluationRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config_path = ROOT / "configs/lstm_eval.yaml"
        cls.config = load_config(cls.config_path)
        cls.artifact_path = resolve_path(cls.config["evaluation"]["output_path"])

    def test_dataset_schema_is_available(self) -> None:
        dataset = self.config["dataset"]
        schema = dataset["feature_schema"]["columns"]
        data_path = resolve_path(dataset["input_path"])
        self.assertTrue(data_path.is_file(), f"Missing configured evaluation dataset: {data_path}")
        frame = pd.read_parquet(data_path) if data_path.suffix == ".parquet" else pd.read_csv(data_path)
        missing = set(schema + [dataset["label_column"]]) - set(frame.columns)
        self.assertFalse(missing, f"Evaluation dataset missing columns: {sorted(missing)}")
        self.assertEqual(len(schema), self.config["model"]["architecture"]["expected_features"])

    def test_authoritative_artifact_structure_and_metrics(self) -> None:
        self.assertTrue(self.artifact_path.is_file(), f"Run scripts/eval_lstm.py first: {self.artifact_path}")
        payload = json.loads(self.artifact_path.read_text(encoding="utf-8"))
        for key in ("artifact_schema_version", "evaluation_mode", "claim_scope", "metadata", "metrics", "latency"):
            self.assertIn(key, payload)
        metrics = payload["metrics"]
        for key in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate", "confusion_matrix", "evaluation_sequence_count"):
            self.assertIn(key, metrics)
        self.assertTrue(all(math.isfinite(float(metrics[key])) for key in (
            "accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"
        )))
        matrix = metrics["confusion_matrix"]
        self.assertEqual(set(matrix), {"TP", "TN", "FP", "FN"})
        self.assertTrue(all(isinstance(value, int) and value >= 0 for value in matrix.values()))
        self.assertEqual(sum(matrix.values()), metrics["evaluation_sequence_count"])
        self.assertEqual(payload["metadata"]["random_seed"], self.config["evaluation"]["random_seed"])
        for key in ("total_throughput_sequences_per_second", "average_latency_ms", "p50_latency_ms", "p95_latency_ms"):
            self.assertTrue(math.isfinite(float(payload["latency"][key])))


if __name__ == "__main__":
    unittest.main()
