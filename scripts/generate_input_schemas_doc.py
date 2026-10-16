#!/usr/bin/env python3
"""Render docs/input_schemas.md from the feature registry and adapter tables.

The capability matrix, schema tables and derivation formulas are generated
from ``src/detection/feature_registry.py`` and ``src/detection/mapping.py``,
so the document cannot drift from the running code.  The narrative sections
are kept in this script.

Usage::

    python scripts/generate_input_schemas_doc.py           # rewrite the doc
    python scripts/generate_input_schemas_doc.py --check   # exit 1 if stale (used by tests)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.detection import capability_matrix as cm  # noqa: E402
from src.detection.feature_registry import CICIDS2017_SCHEMA, NSLKDD_SCHEMA, REGISTRY_VERSION  # noqa: E402
from src.detection.mapping import ADAPTER_VERSION  # noqa: E402

DOC_PATH = ROOT / "docs" / "input_schemas.md"

HEADER = f"""# Detector input schemas and telemetry capability

> **Generated file.** Tables in this document are rendered from
> `src/detection/feature_registry.py` (registry v{REGISTRY_VERSION}) and the adapter
> derivation tables in `src/detection/mapping.py` (adapter v{ADAPTER_VERSION}) by
> `scripts/generate_input_schemas_doc.py`. Edit those sources, then re-run the
> script; `tests/detection/test_capability_matrix.py` fails if this file is stale.

Heimdall-CLI ships two detectors trained on public benchmarks:

| Detector | Schema id | Features | Training data | Unit of input |
|---|---|---|---|---|
| LSTM | `{NSLKDD_SCHEMA.schema_id}` | {NSLKDD_SCHEMA.n_features} | NSL-KDD | window of 20 KDD connection records |
| CNN | `{CICIDS2017_SCHEMA.schema_id}` | {CICIDS2017_SCHEMA.n_features} | CICIDS2017 | one CICFlowMeter flow record |

A model only produces a meaningful score for inputs with the **same semantics**
as its training rows. A tensor of the right shape is not enough: the previous
`alert_to_features()` turned every Wazuh alert into a 41-value vector by
zero-filling 38 features and mapping `rule.level -> hot` and
`source_ip present -> count = 1`. Those values have no relationship to what the
LSTM learned, so its output on them was not evidence of anything. In the same
vein, `NetworkFlow.to_cicids2017_features()` keyed its output with the raw CSV
spellings (`" Destination Port"`) while the trained checkpoint uses
`"Destination Port"`, so every live flow reached the CNN completely
zero-filled.

## How a mapping is judged

Every input passes through an adapter that returns a `MappingReport`
(`src/detection/mapping.py`) with per-feature value, provenance (source fields
and formula), coverage, missing / defaulted / approximated / invalid feature
lists, source type, adapter version, and a status:

| Status | Meaning | Inference |
|---|---|---|
| `mapped` | every required feature valid, coverage >= minimum | runs; verdict authoritative |
| `partial` | every required feature valid, coverage < minimum | only if `DETECTION_ALLOW_PARTIAL_INFERENCE=true`; never authoritative |
| `unsupported` | a required feature is unavailable/invalid, or the source is not a supported telemetry type | never |

* **Coverage** = (features with a valid value, including registry-approved
  training constants) / (features in the schema). The minimum is configurable
  with `DETECTION_MIN_FEATURE_COVERAGE` (default {NSLKDD_SCHEMA.default_min_coverage} for both
  schemas). A required-feature failure blocks inference regardless of coverage.
* **Validation** rejects nulls, non-numeric strings, NaN, +/-inf, non-integral
  counts, non-binary flags, out-of-range values (e.g. a rate of 1.5, a port of
  70000, a negative duration) and categories outside the encoder vocabulary.
  A rejected value is reported as *invalid*; it is never coerced to `0` or to
  a categorical default.
* **Defaults** exist only for features that are constant in the training
  split (scaler variance 0 and mean 0): NSL-KDD `num_outbound_cmds`, and the
  CICIDS2017 bulk-transfer and backward PSH/URG fields. Supplying that
  constant is exact for these models and is still listed under
  `defaulted_features`.
* **Partial inference** (opt-in) imputes each missing non-required feature
  with the training mean -- it contributes exactly 0 after scaling -- and
  lists it as `imputed:<name>` in `ThreatClassification.defaulted_features`.

Result contracts carry this provenance downstream:
`ThreatClassification.source / adapter_version / mapping_status / coverage /
defaulted_features / reason`, plus `DetectionResult.lstm_mapping /
cnn_mapping / authoritative` and `DetectionResult.status`
(`ready` / `warming_up` / `insufficient_data`).

## Conservative routing policy

* An input that maps onto no detector schema gives
  `DetectionResult.status = "insufficient_data"` -- an explicit state, never a
  benign prediction. Unsupported records are not added to the LSTM buffer.
* A result computed from a `partial` mapping is *advisory*: the `detect` node
  keeps it under `state["detection"]` but does not promote it to
  `state["classification"]`; the `explain` node withholds its attributions
  from the LLM; the hallucination guard does not compare the LLM verdict with
  it.
* `route_after_reason` never skips forensics when the detection layer
  reported `insufficient_data` or only a non-authoritative result, even if the
  LLM said "benign" with high confidence. (Forensics still self-skips when no
  memory/disk image was supplied.)
* `/classify` returns `status: "insufficient_data"` with the mapping summary
  instead of a prediction.

## Benchmark performance vs live telemetry capability

The metrics in `docs/lstm_evaluation.md` and `docs/cnn_evaluation.md` are
measured on held-out NSL-KDD / CICIDS2017 rows -- inputs that map natively
(`dataset_replay`, coverage 1.0). They describe how the models perform **on
those benchmarks**. They say nothing about live telemetry unless that
telemetry maps onto the schema with the same semantics, and today none of the
live sources do:

* **Wazuh alerts** (and the enterprise event generator, which emits
  Wazuh-format alerts) are rule matches on log lines, not connection records
  or flows. They are `unsupported` for both detectors. ML verdicts on Wazuh
  alerts are therefore not produced at all; triage relies on the LLM and the
  analyst.
* **tshark flows** (`FlowAssembler` -> `NetworkFlow`) cover
  {{tshark_cic}} of the CICIDS2017 schema and, with a sensor flow history,
  {{tshark_nsl}} of NSL-KDD (content features need payload inspection). Both
  are `partial` under the default policy. Several mapped features are
  *approximated* (flag counting, sub-flow and active/idle semantics differ
  from CICFlowMeter-V3; KDD service/flag are heuristics), so even with partial
  inference enabled the score should be read as indicative only.
* **journalctl / osquery** events carry no connection statistics and are
  `unsupported`.

No claim of live-telemetry detection performance is made anywhere in this
repository; the tests only demonstrate the mapping behaviour described here.
"""

FOOTER = """
## Remaining unsupported input paths

1. **Wazuh / enterprise-generator alerts -> LSTM and CNN.** Unsupported by
   design: a SIEM alert is not a connection record or a flow. Supporting them
   needs a model trained on Heimdall-native alert sequences (out of scope:
   no retraining in this change).
2. **tshark flows -> CNN.** Partial (below 0.9). Closing the gap needs
   FlowAssembler to retain per-packet lengths (packet-length max/min/std/
   variance), merged-sequence IATs (Flow IAT std/max/min), per-direction
   PSH/URG counts, header lengths, `act_data_pkt_fwd`, `min_seg_size_forward`
   and CWR/ECE flags, and to compute bulk statistics instead of hard-coding 0.
3. **tshark flows -> LSTM.** Partial at best: the 13 KDD content features
   (logins, root shells, file creations, ...) need payload or host-audit
   inspection that flows cannot provide; `wrong_fragment` needs IP fragment
   validity from the capture. Window features need a complete, ordered
   per-sensor `FlowHistory`.
4. **ICMP flows -> LSTM.** Unsupported: the KDD `service` of an ICMP
   connection is derived from the ICMP type, which `NetworkFlow` does not keep.
5. **journalctl / osquery -> either detector.** Unsupported: no connection
   statistics. osquery socket rows only yield protocol and remote port.
6. **Alerts that are not dataset replays and carry no embedded flow** have no
   path to either detector. The dataset-replay contract is an alert whose
   `full_log` contains `nslkdd_record` and/or `cicids2017_record` (or a
   collector `LogEvent` of source `replay` with the record under `raw`).
"""


def render() -> str:
    def pct(schema_id: str) -> str:
        from src.detection.feature_registry import SCHEMAS, DefaultPolicy

        counts = cm.summary(schema_id)[cm.SourceType.TSHARK_FLOW]
        n = sum(counts.values())
        usable = n - counts[cm.ProvenanceClass.UNAVAILABLE]
        constants = sum(
            1 for s in SCHEMAS[schema_id].features if s.default_policy is DefaultPolicy.TRAINING_CONSTANT
        )
        return f"{usable} of {n} features (coverage {(usable + constants) / n:.0%} with the {constants} training constant(s))"

    header = HEADER.replace("{tshark_cic}", pct("cicids2017_78")).replace("{tshark_nsl}", pct("nslkdd_41"))
    lines = [header]
    for schema in (NSLKDD_SCHEMA, CICIDS2017_SCHEMA):
        lines.append(f"## `{schema.schema_id}` -- {schema.dataset} ({schema.n_features} features)")
        lines.append("")
        lines.append(schema.record_semantics)
        lines.append("")
        lines.append("### Schema contract")
        lines.append("")
        lines.extend(cm.render_schema_table(schema))
        lines.append("")
        lines.append("### Capability summary")
        lines.append("")
        lines.extend(cm.render_summary_table(schema.schema_id))
        lines.append("")
        lines.append("### Capability matrix")
        lines.append("")
        lines.append(
            "`native` = present in the source; `derivable` = calculable exactly from source fields; "
            "`approx.` = estimated with stated limitations; `—` = unavailable. "
            "Dataset replay supplies every feature natively."
        )
        lines.append("")
        lines.extend(cm.render_matrix_table(schema.schema_id))
        lines.append("")
        lines.append("### Derivations (required inputs and formulas)")
        lines.append("")
        lines.extend(cm.render_derivations(schema.schema_id))
        lines.append("### Why features are unavailable")
        lines.append("")
        lines.extend(cm.render_unavailable_reasons(schema.schema_id))
    lines.append(FOOTER)
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="store_true", help="exit 1 if docs/input_schemas.md is stale")
    args = parser.parse_args()
    content = render()
    if args.check:
        current = DOC_PATH.read_text(encoding="utf-8") if DOC_PATH.exists() else ""
        if current != content:
            print(f"{DOC_PATH.relative_to(ROOT)} is stale; run scripts/generate_input_schemas_doc.py")
            return 1
        print(f"{DOC_PATH.relative_to(ROOT)} is up to date")
        return 0
    DOC_PATH.write_text(content, encoding="utf-8")
    print(f"wrote {DOC_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
