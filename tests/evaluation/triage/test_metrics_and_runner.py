"""Metrics, baselines and the evaluation runner (issue #135). No live LLM is used."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.evaluation.triage import baselines, metrics
from src.evaluation.triage.runner import DEFAULT_BENCH_DIR, evaluate

LABELS = ["benign", "monitor", "escalate", "insufficient_data"]


class TestMetrics:
    def test_per_class_and_confusion(self) -> None:
        t = ["escalate", "escalate", "benign", "monitor"]
        p = ["escalate", "benign", "benign", "escalate"]
        cm = metrics.confusion_matrix(t, p)
        assert cm["escalate"]["benign"] == 1 and cm["monitor"]["escalate"] == 1
        pc = metrics.per_class(t, p)
        assert pc["escalate"]["precision"] == 0.5 and pc["escalate"]["recall"] == 0.5
        assert pc["insufficient_data"]["support"] == 0
        assert metrics.accuracy(t, p) == 0.5

    def test_binary_mapping_excludes_monitor_and_insufficient_truths(self) -> None:
        t = ["escalate", "escalate", "benign", "benign", "monitor", "insufficient_data"]
        p = ["escalate", "monitor", "escalate", "insufficient_data", "escalate", "benign"]
        b = metrics.binary(t, p)
        assert b["denominator_cases"] == 4 and b["excluded_cases"] == 2
        assert (b["tp"], b["fn"], b["fp"], b["tn"]) == (1, 1, 1, 1)
        assert b["fpr"] == 0.5 and b["fnr"] == 0.5

    def test_unsafe_benign_rate(self) -> None:
        t = ["escalate", "monitor", "insufficient_data", "benign"]
        p = ["benign", "monitor", "benign", "benign"]
        assert metrics.unsafe_benign_rate(t, p) == pytest.approx(2 / 3)

    def test_percentile(self) -> None:
        assert metrics.percentile([1, 2, 3, 4], 0.5) == 2.5
        assert metrics.percentile([], 0.5) is None

    def test_bootstrap_is_deterministic_and_bounds_point(self) -> None:
        records = [
            {"family": f"f{i % 3}", "variant": f"v{i}", "expected_label": "escalate", "predicted_label": "escalate" if i % 2 else "benign"}
            for i in range(20)
        ]
        stat = lambda rs: metrics.accuracy([r["expected_label"] for r in rs], [r["predicted_label"] for r in rs])
        a = metrics.bootstrap_ci(records, stat, seed=3, n_resamples=200)
        b = metrics.bootstrap_ci(records, stat, seed=3, n_resamples=200)
        assert a == b
        assert a["low"] <= a["point"] <= a["high"]
        assert a["clusters"] == 20

    def test_summarize_rates(self) -> None:
        records = [
            {"family": "f", "variant": "a", "expected_label": "benign", "predicted_label": "benign", "schema_valid": True,
             "latency_s": 1.0, "ioc_total": 2, "ioc_supported": 1, "ioc_unsupported": 1, "ioc_inferred": 0},
            {"family": "f", "variant": "b", "expected_label": "escalate", "predicted_label": "insufficient_data",
             "schema_valid": False, "latency_s": 3.0, "ioc_total": 0},
        ]
        s = metrics.summarize(records, n_resamples=50)
        assert s["schema_valid_rate"] == 0.5
        assert s["ioc_grounding"]["grounding_rate"] == 0.5
        assert s["latency_s"]["p50"] == 2.0


class TestBaselines:
    def test_majority_uses_dev_labels_only(self) -> None:
        dev = [{"expected_label": "monitor"}] * 3 + [{"expected_label": "benign"}]
        assert baselines.majority_label(dev) == "monitor"

    def test_rule_baseline_uses_catalogue_level(self) -> None:
        case = lambda rule, log="x", **a: {"alert": {"rule_id": rule, "raw_log": log, **a}}
        assert baselines.predict_rule(case("87105")) == "escalate"
        assert baselines.predict_rule(case("5712")) == "monitor"
        assert baselines.predict_rule(case("5715")) == "benign"
        assert baselines.predict_rule(case("999999")) == "insufficient_data"
        assert baselines.predict_rule(case("5712", log="")) == "insufficient_data"

    def test_ml_baseline_abstains_without_detector(self) -> None:
        assert baselines.predict_ml({"ml_result": None}) == "insufficient_data"
        assert baselines.predict_ml({"ml_result": {"predicted_class": "attack"}}) == "escalate"
        assert baselines.predict_ml({"ml_result": {"predicted_class": "benign"}}) == "benign"


class TestRunner:
    @pytest.mark.parametrize("system", ["majority", "rule", "ml"])
    def test_baselines_run_on_identical_heldout_cases(self, system, tmp_path) -> None:
        result = evaluate(system=system, split="heldout", out_dir=tmp_path, n_resamples=50)
        ids = [r["case_id"] for r in result["records"]]
        heldout = json.loads((DEFAULT_BENCH_DIR / "heldout.json").read_text())["cases"]
        assert ids == [c["case_id"] for c in heldout]
        run_dir = Path(result["config"]["run_dir"])
        for name in ("run_config.json", "predictions.jsonl", "metrics.json"):
            assert (run_dir / name).exists()
        written = json.loads((run_dir / "metrics.json").read_text())
        assert written["cases"] == len(heldout)
        assert result["config"]["benchmark_files"]["heldout.json"]["sha256"]

    def test_llm_run_with_fake_model_records_everything(self, tmp_path) -> None:
        """Exercise the LLM path end to end with a scripted backend (valid output,
        invalid JSON, unsupported IOC, timeout) -- no inference results are claimed."""
        import itertools

        from src.reasoning.llm_client import GenerationResult, LLMTimeoutError
        from src.reasoning.triage import AlertTriager

        valid = json.dumps({
            "verdict": "monitor", "confidence": 0.6, "reasoning_steps": ["s"], "recommended_actions": ["a"],
            "extracted_iocs": [{"ioc_type": "ip", "value": "192.0.2.254"}],
        })
        script = itertools.cycle(["valid", "invalid", "timeout"])

        class FakeClient:
            def generate(self, prompt, model, **kwargs):
                self.kwargs = kwargs
                mode = next(script)
                if mode == "timeout":
                    raise LLMTimeoutError("read timed out")
                text = valid if mode == "valid" else "{broken"
                return GenerationResult(text=text, model=model, prompt_tokens=1, completion_tokens=1,
                                        total_tokens=2, duration_seconds=0.01, retries=0)

        client = FakeClient()
        triager = AlertTriager(client, model="fake-model", max_format_retries=0, generation_options={"temperature": 0, "seed": 1})
        result = evaluate(system="llm", split="dev", out_dir=tmp_path, triager=triager, model="fake-model",
                          host="http://fake", options={"temperature": 0, "seed": 1}, max_cases=9, n_resamples=20)
        recs = result["records"]
        assert [r["failure"] for r in recs[:3]] == [None, "llm_invalid_output", "llm_timeout"]
        assert recs[0]["schema_valid"] and not recs[1]["schema_valid"]
        assert recs[0]["ioc_unsupported"] == 1  # 192.0.2.254 is in no case
        assert all(r["predicted_label"] != "benign" for r in recs if r["failure"])
        m = result["metrics"]
        assert m["schema_valid_rate"] == pytest.approx(3 / 9)
        assert m["failures"] == {"llm_invalid_output": 3, "llm_timeout": 3}
        assert m["ioc_grounding"]["grounding_rate"] == 0.0
        assert m["llm_raw"]["cases"] == 9
        cfg = result["config"]
        assert cfg["prompt"]["id"] == "triage" and len(cfg["prompt"]["sha256"]) == 64
        assert cfg["generation_options"] == {"temperature": 0, "seed": 1}
        assert cfg["model"] == "fake-model" and cfg["backend"] == "ollama"
        assert client.kwargs["options"] == {"temperature": 0, "seed": 1}

    def test_prompt_version_pin_is_enforced(self, tmp_path) -> None:
        from src.reasoning.prompt_registry import PromptVersionError

        with pytest.raises(PromptVersionError):
            evaluate(system="llm", split="dev", out_dir=None, triager=object(), prompt_version="0.0.1")

    def test_llm_requires_triager(self) -> None:
        with pytest.raises(ValueError):
            evaluate(system="llm", split="dev", out_dir=None)

    def test_cli_requires_confirmation_for_heldout_llm(self) -> None:
        import subprocess
        import sys

        root = Path(__file__).parents[3]
        proc = subprocess.run(
            [sys.executable, str(root / "scripts" / "eval_triage_v2.py"), "--system", "llm", "--split", "heldout"],
            capture_output=True, text=True, cwd=root,
        )
        assert proc.returncode == 2 and "--confirm-heldout" in proc.stdout
