# Detector input schemas and telemetry capability

> **Generated file.** Tables in this document are rendered from
> `src/detection/feature_registry.py` (registry v1.0.0) and the adapter
> derivation tables in `src/detection/mapping.py` (adapter v1.0.0) by
> `scripts/generate_input_schemas_doc.py`. Edit those sources, then re-run the
> script; `tests/detection/test_capability_matrix.py` fails if this file is stale.

Heimdall-CLI ships two detectors trained on public benchmarks:

| Detector | Schema id | Features | Training data | Unit of input |
|---|---|---|---|---|
| LSTM | `nslkdd_41` | 41 | NSL-KDD | window of 20 KDD connection records |
| CNN | `cicids2017_78` | 78 | CICIDS2017 | one CICFlowMeter flow record |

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
  with `DETECTION_MIN_FEATURE_COVERAGE` (default 0.9 for both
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
  48 of 78 features (coverage 72% with the 8 training constant(s)) of the CICIDS2017 schema and, with a sensor flow history,
  27 of 41 features (coverage 68% with the 1 training constant(s)) of NSL-KDD (content features need payload inspection). Both
  are `partial` under the default policy. Several mapped features are
  *approximated* (flag counting, sub-flow and active/idle semantics differ
  from CICFlowMeter-V3; KDD service/flag are heuristics), so even with partial
  inference enabled the score should be read as indicative only.
* **journalctl / osquery** events carry no connection statistics and are
  `unsupported`.

No claim of live-telemetry detection performance is made anywhere in this
repository; the tests only demonstrate the mapping behaviour described here.

## `nslkdd_41` -- NSL-KDD (41 features)

Each row is one network connection summarised by the KDD'99 feature extractor. 'traffic' features need a 2-second window of prior connections and 'host' features the prior 100 connections to the same destination host. 'content' features need payload inspection. The LSTM consumes a window of 20 consecutive records.

### Schema contract

| # | Feature | Type | Unit | Valid range | Required | Default policy |
|---|---|---|---|---|---|---|
| 0 | `duration` | continuous | seconds | [0, ∞] | yes | none |
| 1 | `protocol_type` | categorical |  | 3 categories | yes | none |
| 2 | `service` | categorical |  | 68 categories | yes | none |
| 3 | `flag` | categorical |  | 11 categories | yes | none |
| 4 | `src_bytes` | count | bytes | [0, ∞] | yes | none |
| 5 | `dst_bytes` | count | bytes | [0, ∞] | yes | none |
| 6 | `land` | binary |  | [0, 1] | no | none |
| 7 | `wrong_fragment` | count | fragments | [0, ∞] | no | none |
| 8 | `urgent` | count | packets | [0, ∞] | no | none |
| 9 | `hot` | count | indicators | [0, ∞] | no | none |
| 10 | `num_failed_logins` | count | attempts | [0, ∞] | no | none |
| 11 | `logged_in` | binary |  | [0, 1] | no | none |
| 12 | `num_compromised` | count | conditions | [0, ∞] | no | none |
| 13 | `root_shell` | binary |  | [0, 1] | no | none |
| 14 | `su_attempted` | count |  | [0, 2] | no | none |
| 15 | `num_root` | count | accesses | [0, ∞] | no | none |
| 16 | `num_file_creations` | count | operations | [0, ∞] | no | none |
| 17 | `num_shells` | count | prompts | [0, ∞] | no | none |
| 18 | `num_access_files` | count | operations | [0, ∞] | no | none |
| 19 | `num_outbound_cmds` | count | commands | [0, ∞] | no | training_constant (0.0) |
| 20 | `is_host_login` | binary |  | [0, 1] | no | none |
| 21 | `is_guest_login` | binary |  | [0, 1] | no | none |
| 22 | `count` | count | connections | [0, 511] | yes | none |
| 23 | `srv_count` | count | connections | [0, 511] | yes | none |
| 24 | `serror_rate` | rate | fraction | [0, 1] | yes | none |
| 25 | `srv_serror_rate` | rate | fraction | [0, 1] | yes | none |
| 26 | `rerror_rate` | rate | fraction | [0, 1] | yes | none |
| 27 | `srv_rerror_rate` | rate | fraction | [0, 1] | yes | none |
| 28 | `same_srv_rate` | rate | fraction | [0, 1] | yes | none |
| 29 | `diff_srv_rate` | rate | fraction | [0, 1] | yes | none |
| 30 | `srv_diff_host_rate` | rate | fraction | [0, 1] | yes | none |
| 31 | `dst_host_count` | count | connections | [0, 255] | yes | none |
| 32 | `dst_host_srv_count` | count | connections | [0, 255] | yes | none |
| 33 | `dst_host_same_srv_rate` | rate | fraction | [0, 1] | yes | none |
| 34 | `dst_host_diff_srv_rate` | rate | fraction | [0, 1] | yes | none |
| 35 | `dst_host_same_src_port_rate` | rate | fraction | [0, 1] | yes | none |
| 36 | `dst_host_srv_diff_host_rate` | rate | fraction | [0, 1] | yes | none |
| 37 | `dst_host_serror_rate` | rate | fraction | [0, 1] | yes | none |
| 38 | `dst_host_srv_serror_rate` | rate | fraction | [0, 1] | yes | none |
| 39 | `dst_host_rerror_rate` | rate | fraction | [0, 1] | yes | none |
| 40 | `dst_host_srv_rerror_rate` | rate | fraction | [0, 1] | yes | none |

### Capability summary

| Source | native | derivable | approximated | unavailable |
|---|---|---|---|---|
| Wazuh alert | 0 | 0 | 2 | 39 |
| journalctl | 0 | 0 | 0 | 41 |
| osquery | 0 | 0 | 2 | 39 |
| tshark flow | 2 | 5 | 20 | 14 |
| Enterprise generator | 0 | 0 | 2 | 39 |
| Dataset replay | 41 | 0 | 0 | 0 |

### Capability matrix

`native` = present in the source; `derivable` = calculable exactly from source fields; `approx.` = estimated with stated limitations; `—` = unavailable. Dataset replay supplies every feature natively.

| Feature | Wazuh alert | journalctl | osquery | tshark flow | Enterprise generator | Dataset replay |
|---|---|---|---|---|---|---|
| `duration` | — | — | — | native | — | native |
| `protocol_type` | approx. | — | approx. | native | approx. | native |
| `service` | approx. | — | approx. | approx. | approx. | native |
| `flag` | — | — | — | approx. | — | native |
| `src_bytes` | — | — | — | derivable | — | native |
| `dst_bytes` | — | — | — | derivable | — | native |
| `land` | — | — | — | derivable | — | native |
| `wrong_fragment` | — | — | — | — | — | native |
| `urgent` | — | — | — | approx. | — | native |
| `hot` | — | — | — | — | — | native |
| `num_failed_logins` | — | — | — | — | — | native |
| `logged_in` | — | — | — | — | — | native |
| `num_compromised` | — | — | — | — | — | native |
| `root_shell` | — | — | — | — | — | native |
| `su_attempted` | — | — | — | — | — | native |
| `num_root` | — | — | — | — | — | native |
| `num_file_creations` | — | — | — | — | — | native |
| `num_shells` | — | — | — | — | — | native |
| `num_access_files` | — | — | — | — | — | native |
| `num_outbound_cmds` | — | — | — | — | — | native |
| `is_host_login` | — | — | — | — | — | native |
| `is_guest_login` | — | — | — | — | — | native |
| `count` | — | — | — | derivable | — | native |
| `srv_count` | — | — | — | approx. | — | native |
| `serror_rate` | — | — | — | approx. | — | native |
| `srv_serror_rate` | — | — | — | approx. | — | native |
| `rerror_rate` | — | — | — | approx. | — | native |
| `srv_rerror_rate` | — | — | — | approx. | — | native |
| `same_srv_rate` | — | — | — | approx. | — | native |
| `diff_srv_rate` | — | — | — | approx. | — | native |
| `srv_diff_host_rate` | — | — | — | approx. | — | native |
| `dst_host_count` | — | — | — | derivable | — | native |
| `dst_host_srv_count` | — | — | — | approx. | — | native |
| `dst_host_same_srv_rate` | — | — | — | approx. | — | native |
| `dst_host_diff_srv_rate` | — | — | — | approx. | — | native |
| `dst_host_same_src_port_rate` | — | — | — | approx. | — | native |
| `dst_host_srv_diff_host_rate` | — | — | — | approx. | — | native |
| `dst_host_serror_rate` | — | — | — | approx. | — | native |
| `dst_host_srv_serror_rate` | — | — | — | approx. | — | native |
| `dst_host_rerror_rate` | — | — | — | approx. | — | native |
| `dst_host_srv_rerror_rate` | — | — | — | approx. | — | native |

### Derivations (required inputs and formulas)

#### Wazuh alert

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `protocol_type` | approximated | `full_log.data.protocol` | lower(data.protocol) when tcp/udp/icmp | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |
| `service` | approximated | `full_log.data.protocol`, `full_log.data.dstport` | KDD service name for (data.protocol, data.dstport) | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |

#### osquery

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `protocol_type` | approximated | `process_open_sockets.protocol` | IANA protocol number 6/17/1 -> tcp/udp/icmp | A socket-table snapshot, not a completed connection. |
| `service` | approximated | `process_open_sockets.protocol`, `process_open_sockets.remote_port` | KDD service name for (protocol, remote_port) | A socket-table snapshot, not a completed connection. |

#### tshark flow

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `duration` | native | `duration` | duration (s) |  |
| `protocol_type` | native | `protocol` | protocol (tcp/udp/icmp) |  |
| `service` | approximated | `protocol`, `dst_port` | KDD service name for (protocol, dst_port); unmapped ports -> 'other' | Bro identified services by port; KDD's 'private' vs 'other' split cannot be reproduced; ICMP needs the ICMP type. |
| `flag` | approximated | `syn_count`, `fin_count`, `rst_count`, `fwd_packet_count`, `bwd_packet_count` | conn_state heuristic from aggregate TCP flag counts (SF/S0/S1/REJ/RSTO/OTH) | Direction of RST/FIN is not retained, so RSTR/RSTOS0/S2/S3/SH are folded into RSTO/S1. |
| `src_bytes` | derivable | `subflow_fwd_bytes` | sum of forward payload bytes |  |
| `dst_bytes` | derivable | `subflow_bwd_bytes` | sum of backward payload bytes |  |
| `land` | derivable | `src_ip`, `dst_ip`, `src_port`, `dst_port` | 1 if src_ip == dst_ip and src_port == dst_port else 0 |  |
| `urgent` | approximated | `urg_count` | urg_count | KDD counts urgent packets per connection; URG flags are counted over both directions. |
| `count` | derivable | `dst_ip`, `start_time`, `FlowHistory` | same-host connections in the last 2 s | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. |
| `srv_count` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | same-service connections in the last 2 s | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `serror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | SYN-error (S0-S3) fraction of 'count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `srv_serror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | SYN-error fraction of 'srv_count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `rerror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | REJ fraction of 'count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `srv_rerror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | REJ fraction of 'srv_count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `same_srv_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | same-service fraction of 'count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `diff_srv_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | different-service fraction of 'count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `srv_diff_host_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | different-host fraction of 'srv_count' connections | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_count` | derivable | `dst_ip`, `FlowHistory` | same-host connections among the last 100 | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. |
| `dst_host_srv_count` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | same-service connections among the last 100 | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_same_srv_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | same-service fraction of dst_host_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_diff_srv_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | different-service fraction of dst_host_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_same_src_port_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | same-source-port fraction of dst_host_srv_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_srv_diff_host_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | different-host fraction of dst_host_srv_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_serror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | SYN-error fraction of dst_host_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_srv_serror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | SYN-error fraction of dst_host_srv_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_rerror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | REJ fraction of dst_host_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |
| `dst_host_srv_rerror_rate` | approximated | `dst_ip`, `src_port`, `service`, `flag`, `FlowHistory` | REJ fraction of dst_host_srv_count | Requires the sensor's complete, ordered flow history (FlowHistory); KDD computes this over every connection the sensor saw. Depends on the approximated 'service'/'flag'. |

#### Enterprise generator

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `protocol_type` | approximated | `full_log.data.protocol` | lower(data.protocol) when tcp/udp/icmp | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |
| `service` | approximated | `full_log.data.protocol`, `full_log.data.dstport` | KDD service name for (data.protocol, data.dstport) | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |

### Why features are unavailable

- **Wazuh alert**
  - 39 feature(s): `duration`, `flag`, `src_bytes`, `dst_bytes`, `land`, `wrong_fragment`, `urgent`, `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `num_outbound_cmds`, `is_host_login`, `is_guest_login`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`, `srv_rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `srv_diff_host_rate`, `dst_host_count`, `dst_host_srv_count`, `dst_host_same_srv_rate`, `dst_host_diff_srv_rate`, `dst_host_same_src_port_rate`, `dst_host_srv_diff_host_rate`, `dst_host_serror_rate`, `dst_host_srv_serror_rate`, `dst_host_rerror_rate`, `dst_host_srv_rerror_rate` — A SIEM alert is a rule match on a log line, not a connection record: it has no connection duration, byte counts, connection state or connection window. Wazuh fields such as rule.level or a source IP are not substitutes (the previous severity->'hot' and IP-presence->'count' mappings were semantically invalid).
- **journalctl**
  - 41 feature(s): `duration`, `protocol_type`, `service`, `flag`, `src_bytes`, `dst_bytes`, `land`, `wrong_fragment`, `urgent`, `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `num_outbound_cmds`, `is_host_login`, `is_guest_login`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`, `srv_rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `srv_diff_host_rate`, `dst_host_count`, `dst_host_srv_count`, `dst_host_same_srv_rate`, `dst_host_diff_srv_rate`, `dst_host_same_src_port_rate`, `dst_host_srv_diff_host_rate`, `dst_host_serror_rate`, `dst_host_srv_serror_rate`, `dst_host_rerror_rate`, `dst_host_srv_rerror_rate` — journald entries are free-text log messages with no network-connection fields.
- **osquery**
  - 39 feature(s): `duration`, `flag`, `src_bytes`, `dst_bytes`, `land`, `wrong_fragment`, `urgent`, `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `num_outbound_cmds`, `is_host_login`, `is_guest_login`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`, `srv_rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `srv_diff_host_rate`, `dst_host_count`, `dst_host_srv_count`, `dst_host_same_srv_rate`, `dst_host_diff_srv_rate`, `dst_host_same_src_port_rate`, `dst_host_srv_diff_host_rate`, `dst_host_serror_rate`, `dst_host_srv_serror_rate`, `dst_host_rerror_rate`, `dst_host_srv_rerror_rate` — osquery's process/socket tables are point-in-time snapshots with no byte, packet, timing or connection-state counters.
- **tshark flow**
  - 1 feature(s): `wrong_fragment` — IP fragment validity is not exported by the tshark field capture.
  - 12 feature(s): `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `is_host_login`, `is_guest_login` — Content feature: needs payload/host-audit inspection of the session; flows carry no payload.
  - 1 feature(s): `num_outbound_cmds` — Content feature; constant 0 in training so the training constant is used.
- **Enterprise generator**
  - 39 feature(s): `duration`, `flag`, `src_bytes`, `dst_bytes`, `land`, `wrong_fragment`, `urgent`, `hot`, `num_failed_logins`, `logged_in`, `num_compromised`, `root_shell`, `su_attempted`, `num_root`, `num_file_creations`, `num_shells`, `num_access_files`, `num_outbound_cmds`, `is_host_login`, `is_guest_login`, `count`, `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`, `srv_rerror_rate`, `same_srv_rate`, `diff_srv_rate`, `srv_diff_host_rate`, `dst_host_count`, `dst_host_srv_count`, `dst_host_same_srv_rate`, `dst_host_diff_srv_rate`, `dst_host_same_src_port_rate`, `dst_host_srv_diff_host_rate`, `dst_host_serror_rate`, `dst_host_srv_serror_rate`, `dst_host_rerror_rate`, `dst_host_srv_rerror_rate` — A SIEM alert is a rule match on a log line, not a connection record: it has no connection duration, byte counts, connection state or connection window. Wazuh fields such as rule.level or a source IP are not substitutes (the previous severity->'hot' and IP-presence->'count' mappings were semantically invalid). The generator emits Wazuh-format alerts only.

## `cicids2017_78` -- CICIDS2017 (78 features)

Each row is one bidirectional flow produced by CICFlowMeter-V3 from full packet captures (payload lengths, per-packet header lengths, inter-arrival times, TCP flags and bulk-transfer statistics).

### Schema contract

| # | Feature | Type | Unit | Valid range | Required | Default policy |
|---|---|---|---|---|---|---|
| 0 | `Destination Port` | count | port | [0, 65535] | yes | none |
| 1 | `Flow Duration` | continuous | microseconds | [0, ∞] | yes | none |
| 2 | `Total Fwd Packets` | count | packets | [0, ∞] | yes | none |
| 3 | `Total Backward Packets` | count | packets | [0, ∞] | yes | none |
| 4 | `Total Length of Fwd Packets` | continuous | bytes | [0, ∞] | yes | none |
| 5 | `Total Length of Bwd Packets` | continuous | bytes | [0, ∞] | yes | none |
| 6 | `Fwd Packet Length Max` | continuous | bytes | [0, ∞] | no | none |
| 7 | `Fwd Packet Length Min` | continuous | bytes | [0, ∞] | no | none |
| 8 | `Fwd Packet Length Mean` | continuous | bytes | [0, ∞] | no | none |
| 9 | `Fwd Packet Length Std` | continuous | bytes | [0, ∞] | no | none |
| 10 | `Bwd Packet Length Max` | continuous | bytes | [0, ∞] | no | none |
| 11 | `Bwd Packet Length Min` | continuous | bytes | [0, ∞] | no | none |
| 12 | `Bwd Packet Length Mean` | continuous | bytes | [0, ∞] | no | none |
| 13 | `Bwd Packet Length Std` | continuous | bytes | [0, ∞] | no | none |
| 14 | `Flow Bytes/s` | continuous | bytes/second | [0, ∞] | no | none |
| 15 | `Flow Packets/s` | continuous | packets/second | [0, ∞] | no | none |
| 16 | `Flow IAT Mean` | continuous | microseconds | [0, ∞] | no | none |
| 17 | `Flow IAT Std` | continuous | microseconds | [0, ∞] | no | none |
| 18 | `Flow IAT Max` | continuous | microseconds | [0, ∞] | no | none |
| 19 | `Flow IAT Min` | continuous | microseconds | [0, ∞] | no | none |
| 20 | `Fwd IAT Total` | continuous | microseconds | [0, ∞] | no | none |
| 21 | `Fwd IAT Mean` | continuous | microseconds | [0, ∞] | no | none |
| 22 | `Fwd IAT Std` | continuous | microseconds | [0, ∞] | no | none |
| 23 | `Fwd IAT Max` | continuous | microseconds | [0, ∞] | no | none |
| 24 | `Fwd IAT Min` | continuous | microseconds | [0, ∞] | no | none |
| 25 | `Bwd IAT Total` | continuous | microseconds | [0, ∞] | no | none |
| 26 | `Bwd IAT Mean` | continuous | microseconds | [0, ∞] | no | none |
| 27 | `Bwd IAT Std` | continuous | microseconds | [0, ∞] | no | none |
| 28 | `Bwd IAT Max` | continuous | microseconds | [0, ∞] | no | none |
| 29 | `Bwd IAT Min` | continuous | microseconds | [0, ∞] | no | none |
| 30 | `Fwd PSH Flags` | count | packets | [0, ∞] | no | none |
| 31 | `Bwd PSH Flags` | count | packets | [0, ∞] | no | training_constant (0.0) |
| 32 | `Fwd URG Flags` | count | packets | [0, ∞] | no | none |
| 33 | `Bwd URG Flags` | count | packets | [0, ∞] | no | training_constant (0.0) |
| 34 | `Fwd Header Length` | continuous | bytes | any finite | no | none |
| 35 | `Bwd Header Length` | continuous | bytes | any finite | no | none |
| 36 | `Fwd Packets/s` | continuous | packets/second | [0, ∞] | no | none |
| 37 | `Bwd Packets/s` | continuous | packets/second | [0, ∞] | no | none |
| 38 | `Min Packet Length` | continuous | bytes | [0, ∞] | no | none |
| 39 | `Max Packet Length` | continuous | bytes | [0, ∞] | no | none |
| 40 | `Packet Length Mean` | continuous | bytes | [0, ∞] | no | none |
| 41 | `Packet Length Std` | continuous | bytes | [0, ∞] | no | none |
| 42 | `Packet Length Variance` | continuous | bytes^2 | [0, ∞] | no | none |
| 43 | `FIN Flag Count` | count | packets | [0, ∞] | no | none |
| 44 | `SYN Flag Count` | count | packets | [0, ∞] | no | none |
| 45 | `RST Flag Count` | count | packets | [0, ∞] | no | none |
| 46 | `PSH Flag Count` | count | packets | [0, ∞] | no | none |
| 47 | `ACK Flag Count` | count | packets | [0, ∞] | no | none |
| 48 | `URG Flag Count` | count | packets | [0, ∞] | no | none |
| 49 | `CWE Flag Count` | count | packets | [0, ∞] | no | none |
| 50 | `ECE Flag Count` | count | packets | [0, ∞] | no | none |
| 51 | `Down/Up Ratio` | continuous | ratio | [0, ∞] | no | none |
| 52 | `Average Packet Size` | continuous | bytes | [0, ∞] | no | none |
| 53 | `Avg Fwd Segment Size` | continuous | bytes | [0, ∞] | no | none |
| 54 | `Avg Bwd Segment Size` | continuous | bytes | [0, ∞] | no | none |
| 55 | `Fwd Header Length.1` | continuous | bytes | any finite | no | none |
| 56 | `Fwd Avg Bytes/Bulk` | continuous | bytes | [0, ∞] | no | training_constant (0.0) |
| 57 | `Fwd Avg Packets/Bulk` | continuous | packets | [0, ∞] | no | training_constant (0.0) |
| 58 | `Fwd Avg Bulk Rate` | continuous | bytes/second | [0, ∞] | no | training_constant (0.0) |
| 59 | `Bwd Avg Bytes/Bulk` | continuous | bytes | [0, ∞] | no | training_constant (0.0) |
| 60 | `Bwd Avg Packets/Bulk` | continuous | packets | [0, ∞] | no | training_constant (0.0) |
| 61 | `Bwd Avg Bulk Rate` | continuous | bytes/second | [0, ∞] | no | training_constant (0.0) |
| 62 | `Subflow Fwd Packets` | count | packets | [0, ∞] | no | none |
| 63 | `Subflow Fwd Bytes` | continuous | bytes | [0, ∞] | no | none |
| 64 | `Subflow Bwd Packets` | count | packets | [0, ∞] | no | none |
| 65 | `Subflow Bwd Bytes` | continuous | bytes | [0, ∞] | no | none |
| 66 | `Init_Win_bytes_forward` | continuous | bytes | [-1, 65535] | no | none |
| 67 | `Init_Win_bytes_backward` | continuous | bytes | [-1, 65535] | no | none |
| 68 | `act_data_pkt_fwd` | count | packets | [0, ∞] | no | none |
| 69 | `min_seg_size_forward` | continuous | bytes | any finite | no | none |
| 70 | `Active Mean` | continuous | microseconds | [0, ∞] | no | none |
| 71 | `Active Std` | continuous | microseconds | [0, ∞] | no | none |
| 72 | `Active Max` | continuous | microseconds | [0, ∞] | no | none |
| 73 | `Active Min` | continuous | microseconds | [0, ∞] | no | none |
| 74 | `Idle Mean` | continuous | microseconds | [0, ∞] | no | none |
| 75 | `Idle Std` | continuous | microseconds | [0, ∞] | no | none |
| 76 | `Idle Max` | continuous | microseconds | [0, ∞] | no | none |
| 77 | `Idle Min` | continuous | microseconds | [0, ∞] | no | none |

### Capability summary

| Source | native | derivable | approximated | unavailable |
|---|---|---|---|---|
| Wazuh alert | 0 | 0 | 1 | 77 |
| journalctl | 0 | 0 | 0 | 78 |
| osquery | 0 | 0 | 1 | 77 |
| tshark flow | 11 | 17 | 20 | 30 |
| Enterprise generator | 0 | 0 | 1 | 77 |
| Dataset replay | 78 | 0 | 0 | 0 |

### Capability matrix

`native` = present in the source; `derivable` = calculable exactly from source fields; `approx.` = estimated with stated limitations; `—` = unavailable. Dataset replay supplies every feature natively.

| Feature | Wazuh alert | journalctl | osquery | tshark flow | Enterprise generator | Dataset replay |
|---|---|---|---|---|---|---|
| `Destination Port` | approx. | — | approx. | native | approx. | native |
| `Flow Duration` | — | — | — | derivable | — | native |
| `Total Fwd Packets` | — | — | — | native | — | native |
| `Total Backward Packets` | — | — | — | native | — | native |
| `Total Length of Fwd Packets` | — | — | — | derivable | — | native |
| `Total Length of Bwd Packets` | — | — | — | derivable | — | native |
| `Fwd Packet Length Max` | — | — | — | — | — | native |
| `Fwd Packet Length Min` | — | — | — | — | — | native |
| `Fwd Packet Length Mean` | — | — | — | derivable | — | native |
| `Fwd Packet Length Std` | — | — | — | — | — | native |
| `Bwd Packet Length Max` | — | — | — | — | — | native |
| `Bwd Packet Length Min` | — | — | — | — | — | native |
| `Bwd Packet Length Mean` | — | — | — | derivable | — | native |
| `Bwd Packet Length Std` | — | — | — | — | — | native |
| `Flow Bytes/s` | — | — | — | derivable | — | native |
| `Flow Packets/s` | — | — | — | derivable | — | native |
| `Flow IAT Mean` | — | — | — | derivable | — | native |
| `Flow IAT Std` | — | — | — | — | — | native |
| `Flow IAT Max` | — | — | — | — | — | native |
| `Flow IAT Min` | — | — | — | — | — | native |
| `Fwd IAT Total` | — | — | — | derivable | — | native |
| `Fwd IAT Mean` | — | — | — | native | — | native |
| `Fwd IAT Std` | — | — | — | native | — | native |
| `Fwd IAT Max` | — | — | — | native | — | native |
| `Fwd IAT Min` | — | — | — | native | — | native |
| `Bwd IAT Total` | — | — | — | derivable | — | native |
| `Bwd IAT Mean` | — | — | — | native | — | native |
| `Bwd IAT Std` | — | — | — | native | — | native |
| `Bwd IAT Max` | — | — | — | native | — | native |
| `Bwd IAT Min` | — | — | — | native | — | native |
| `Fwd PSH Flags` | — | — | — | — | — | native |
| `Bwd PSH Flags` | — | — | — | — | — | native |
| `Fwd URG Flags` | — | — | — | — | — | native |
| `Bwd URG Flags` | — | — | — | — | — | native |
| `Fwd Header Length` | — | — | — | — | — | native |
| `Bwd Header Length` | — | — | — | — | — | native |
| `Fwd Packets/s` | — | — | — | derivable | — | native |
| `Bwd Packets/s` | — | — | — | derivable | — | native |
| `Min Packet Length` | — | — | — | — | — | native |
| `Max Packet Length` | — | — | — | — | — | native |
| `Packet Length Mean` | — | — | — | derivable | — | native |
| `Packet Length Std` | — | — | — | — | — | native |
| `Packet Length Variance` | — | — | — | — | — | native |
| `FIN Flag Count` | — | — | — | approx. | — | native |
| `SYN Flag Count` | — | — | — | approx. | — | native |
| `RST Flag Count` | — | — | — | approx. | — | native |
| `PSH Flag Count` | — | — | — | approx. | — | native |
| `ACK Flag Count` | — | — | — | approx. | — | native |
| `URG Flag Count` | — | — | — | approx. | — | native |
| `CWE Flag Count` | — | — | — | — | — | native |
| `ECE Flag Count` | — | — | — | — | — | native |
| `Down/Up Ratio` | — | — | — | derivable | — | native |
| `Average Packet Size` | — | — | — | derivable | — | native |
| `Avg Fwd Segment Size` | — | — | — | derivable | — | native |
| `Avg Bwd Segment Size` | — | — | — | derivable | — | native |
| `Fwd Header Length.1` | — | — | — | — | — | native |
| `Fwd Avg Bytes/Bulk` | — | — | — | — | — | native |
| `Fwd Avg Packets/Bulk` | — | — | — | — | — | native |
| `Fwd Avg Bulk Rate` | — | — | — | — | — | native |
| `Bwd Avg Bytes/Bulk` | — | — | — | — | — | native |
| `Bwd Avg Packets/Bulk` | — | — | — | — | — | native |
| `Bwd Avg Bulk Rate` | — | — | — | — | — | native |
| `Subflow Fwd Packets` | — | — | — | approx. | — | native |
| `Subflow Fwd Bytes` | — | — | — | approx. | — | native |
| `Subflow Bwd Packets` | — | — | — | approx. | — | native |
| `Subflow Bwd Bytes` | — | — | — | approx. | — | native |
| `Init_Win_bytes_forward` | — | — | — | approx. | — | native |
| `Init_Win_bytes_backward` | — | — | — | approx. | — | native |
| `act_data_pkt_fwd` | — | — | — | — | — | native |
| `min_seg_size_forward` | — | — | — | — | — | native |
| `Active Mean` | — | — | — | approx. | — | native |
| `Active Std` | — | — | — | approx. | — | native |
| `Active Max` | — | — | — | approx. | — | native |
| `Active Min` | — | — | — | approx. | — | native |
| `Idle Mean` | — | — | — | approx. | — | native |
| `Idle Std` | — | — | — | approx. | — | native |
| `Idle Max` | — | — | — | approx. | — | native |
| `Idle Min` | — | — | — | approx. | — | native |

### Derivations (required inputs and formulas)

#### Wazuh alert

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `Destination Port` | approximated | `full_log.data.dstport` | int(data.dstport) | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |

#### osquery

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `Destination Port` | approximated | `process_open_sockets.remote_port` | int(remote_port) | Socket table snapshot; the remote port of an outbound socket. |

#### tshark flow

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `Destination Port` | native | `dst_port` | dst_port |  |
| `Flow Duration` | derivable | `duration` | duration_seconds * 1e6 |  |
| `Total Fwd Packets` | native | `fwd_packet_count` | fwd_packet_count |  |
| `Total Backward Packets` | native | `bwd_packet_count` | bwd_packet_count |  |
| `Total Length of Fwd Packets` | derivable | `subflow_fwd_bytes` | sum of forward transport-payload lengths | NetworkFlow.fwd_byte_count is frame length; the payload sum is used to match CICFlowMeter. |
| `Total Length of Bwd Packets` | derivable | `subflow_bwd_bytes` | sum of backward transport-payload lengths |  |
| `Fwd Packet Length Mean` | derivable | `subflow_fwd_bytes`, `fwd_packet_count` | subflow_fwd_bytes / fwd_packet_count (0 if no packets) |  |
| `Bwd Packet Length Mean` | derivable | `subflow_bwd_bytes`, `bwd_packet_count` | subflow_bwd_bytes / bwd_packet_count (0 if no packets) |  |
| `Flow Bytes/s` | derivable | `subflow_fwd_bytes`, `subflow_bwd_bytes`, `duration` | payload_bytes / duration_seconds | Undefined (missing) for zero-duration flows; CICIDS2017 stores Infinity there. |
| `Flow Packets/s` | derivable | `fwd_packet_count`, `bwd_packet_count`, `duration` | total_packets / duration_seconds | Undefined (missing) for zero-duration flows. |
| `Flow IAT Mean` | derivable | `duration`, `fwd_packet_count`, `bwd_packet_count` | duration_us / (total_packets - 1) |  |
| `Fwd IAT Total` | derivable | `fwd_iat_mean`, `fwd_packet_count` | fwd_iat_mean * (fwd_packet_count - 1) |  |
| `Fwd IAT Mean` | native | `fwd_iat_mean` | fwd_iat_mean (us) |  |
| `Fwd IAT Std` | native | `fwd_iat_std` | fwd_iat_std (us, population std) |  |
| `Fwd IAT Max` | native | `fwd_iat_max` | fwd_iat_max (us) |  |
| `Fwd IAT Min` | native | `fwd_iat_min` | fwd_iat_min (us) |  |
| `Bwd IAT Total` | derivable | `bwd_iat_mean`, `bwd_packet_count` | bwd_iat_mean * (bwd_packet_count - 1) |  |
| `Bwd IAT Mean` | native | `bwd_iat_mean` | bwd_iat_mean (us) |  |
| `Bwd IAT Std` | native | `bwd_iat_std` | bwd_iat_std (us, population std) |  |
| `Bwd IAT Max` | native | `bwd_iat_max` | bwd_iat_max (us) |  |
| `Bwd IAT Min` | native | `bwd_iat_min` | bwd_iat_min (us) |  |
| `Fwd Packets/s` | derivable | `fwd_packet_count`, `duration` | fwd_packet_count / duration_seconds |  |
| `Bwd Packets/s` | derivable | `bwd_packet_count`, `duration` | bwd_packet_count / duration_seconds |  |
| `Packet Length Mean` | derivable | `subflow_fwd_bytes`, `subflow_bwd_bytes`, `fwd_packet_count`, `bwd_packet_count` | payload_bytes / total_packets |  |
| `FIN Flag Count` | approximated | `fin_count` | fin_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `SYN Flag Count` | approximated | `syn_count` | syn_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `RST Flag Count` | approximated | `rst_count` | rst_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `PSH Flag Count` | approximated | `psh_count` | psh_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `ACK Flag Count` | approximated | `ack_count` | ack_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `URG Flag Count` | approximated | `urg_count` | urg_count | Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for CICIDS2017) has known direction/counting inconsistencies for these flags. |
| `Down/Up Ratio` | derivable | `bwd_packet_count`, `fwd_packet_count` | floor(bwd_packet_count / fwd_packet_count) |  |
| `Average Packet Size` | derivable | `subflow_fwd_bytes`, `subflow_bwd_bytes`, `fwd_packet_count`, `bwd_packet_count` | payload_bytes / total_packets |  |
| `Avg Fwd Segment Size` | derivable | `subflow_fwd_bytes`, `fwd_packet_count` | subflow_fwd_bytes / fwd_packet_count (0 if no packets) |  |
| `Avg Bwd Segment Size` | derivable | `subflow_bwd_bytes`, `bwd_packet_count` | subflow_bwd_bytes / bwd_packet_count (0 if no packets) |  |
| `Subflow Fwd Packets` | approximated | `subflow_fwd_packets` | subflow_fwd_packets | FlowAssembler treats the whole flow as one sub-flow; CICFlowMeter averages over detected sub-flows. |
| `Subflow Fwd Bytes` | approximated | `subflow_fwd_bytes` | subflow_fwd_bytes | Whole flow treated as a single sub-flow. |
| `Subflow Bwd Packets` | approximated | `subflow_bwd_packets` | subflow_bwd_packets | Whole flow treated as a single sub-flow. |
| `Subflow Bwd Bytes` | approximated | `subflow_bwd_bytes` | subflow_bwd_bytes | Whole flow treated as a single sub-flow. |
| `Init_Win_bytes_forward` | approximated | `init_win_bytes_fwd`, `protocol`, `fwd_packet_count` | init_win_bytes_fwd for TCP; -1 when no forward TCP packet was seen | FlowAssembler stores 0 for 'not seen'; mapped back to CICFlowMeter's -1 from the packet count. |
| `Init_Win_bytes_backward` | approximated | `init_win_bytes_bwd`, `protocol`, `bwd_packet_count` | init_win_bytes_bwd for TCP; -1 when no backward TCP packet was seen | FlowAssembler stores 0 for 'not seen'; mapped back to CICFlowMeter's -1 from the packet count. |
| `Active Mean` | approximated | `active_mean` | active_mean (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Active Std` | approximated | `active_std` | active_std (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Active Max` | approximated | `active_max` | active_max (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Active Min` | approximated | `active_min` | active_min (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Idle Mean` | approximated | `idle_mean` | idle_mean (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Idle Std` | approximated | `idle_std` | idle_std (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Idle Max` | approximated | `idle_max` | idle_max (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |
| `Idle Min` | approximated | `idle_min` | idle_min (us) | FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries. |

#### Enterprise generator

| Feature | Class | Required inputs | Formula | Limitation |
|---|---|---|---|---|
| `Destination Port` | approximated | `full_log.data.dstport` | int(data.dstport) | Only firewall/network decoders (e.g. iptables) populate data.protocol; one alert is not one connection, so this describes the alerting event, not a KDD record. |

### Why features are unavailable

- **Wazuh alert**
  - 77 feature(s): `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Mean`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Mean`, `Bwd Packet Length Std`, `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Total`, `Fwd IAT Mean`, `Fwd IAT Std`, `Fwd IAT Max`, `Fwd IAT Min`, `Bwd IAT Total`, `Bwd IAT Mean`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min`, `Fwd PSH Flags`, `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `Fwd Header Length`, `Bwd Header Length`, `Fwd Packets/s`, `Bwd Packets/s`, `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`, `Packet Length Std`, `Packet Length Variance`, `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count`, `Down/Up Ratio`, `Average Packet Size`, `Avg Fwd Segment Size`, `Avg Bwd Segment Size`, `Fwd Header Length.1`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`, `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward`, `act_data_pkt_fwd`, `min_seg_size_forward`, `Active Mean`, `Active Std`, `Active Max`, `Active Min`, `Idle Mean`, `Idle Std`, `Idle Max`, `Idle Min` — A SIEM alert carries no packet-level flow statistics; CICFlowMeter features need the packets.
- **journalctl**
  - 78 feature(s): `Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Mean`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Mean`, `Bwd Packet Length Std`, `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Total`, `Fwd IAT Mean`, `Fwd IAT Std`, `Fwd IAT Max`, `Fwd IAT Min`, `Bwd IAT Total`, `Bwd IAT Mean`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min`, `Fwd PSH Flags`, `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `Fwd Header Length`, `Bwd Header Length`, `Fwd Packets/s`, `Bwd Packets/s`, `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`, `Packet Length Std`, `Packet Length Variance`, `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count`, `Down/Up Ratio`, `Average Packet Size`, `Avg Fwd Segment Size`, `Avg Bwd Segment Size`, `Fwd Header Length.1`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`, `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward`, `act_data_pkt_fwd`, `min_seg_size_forward`, `Active Mean`, `Active Std`, `Active Max`, `Active Min`, `Idle Mean`, `Idle Std`, `Idle Max`, `Idle Min` — journald entries are free-text log messages with no network-connection fields.
- **osquery**
  - 77 feature(s): `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Mean`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Mean`, `Bwd Packet Length Std`, `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Total`, `Fwd IAT Mean`, `Fwd IAT Std`, `Fwd IAT Max`, `Fwd IAT Min`, `Bwd IAT Total`, `Bwd IAT Mean`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min`, `Fwd PSH Flags`, `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `Fwd Header Length`, `Bwd Header Length`, `Fwd Packets/s`, `Bwd Packets/s`, `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`, `Packet Length Std`, `Packet Length Variance`, `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count`, `Down/Up Ratio`, `Average Packet Size`, `Avg Fwd Segment Size`, `Avg Bwd Segment Size`, `Fwd Header Length.1`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`, `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward`, `act_data_pkt_fwd`, `min_seg_size_forward`, `Active Mean`, `Active Std`, `Active Max`, `Active Min`, `Idle Mean`, `Idle Std`, `Idle Max`, `Idle Min` — osquery's process/socket tables are point-in-time snapshots with no byte, packet, timing or connection-state counters.
- **tshark flow**
  - 10 feature(s): `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Std`, `Min Packet Length`, `Max Packet Length`, `Packet Length Std`, `Packet Length Variance` — FlowAssembler does not retain per-packet lengths, so max/min/std cannot be recovered.
  - 3 feature(s): `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min` — Needs inter-arrival times over the merged packet sequence; only per-direction IATs are kept.
  - 2 feature(s): `Fwd PSH Flags`, `Fwd URG Flags` — Flag counts are aggregated over both directions.
  - 2 feature(s): `Bwd PSH Flags`, `Bwd URG Flags` — Not captured; constant 0 in training so the training constant is used.
  - 3 feature(s): `Fwd Header Length`, `Bwd Header Length`, `Fwd Header Length.1` — Per-packet header lengths are not captured.
  - 1 feature(s): `CWE Flag Count` — tshark field export does not include the CWR flag.
  - 1 feature(s): `ECE Flag Count` — tshark field export does not include the ECE flag.
  - 6 feature(s): `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate` — FlowAssembler hard-codes 0 instead of computing bulk statistics; constant 0 in training so the training constant is used.
  - 1 feature(s): `act_data_pkt_fwd` — Count of forward packets with payload is not retained.
  - 1 feature(s): `min_seg_size_forward` — Minimum forward segment size is not retained.
- **Enterprise generator**
  - 77 feature(s): `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Fwd Packet Length Max`, `Fwd Packet Length Min`, `Fwd Packet Length Mean`, `Fwd Packet Length Std`, `Bwd Packet Length Max`, `Bwd Packet Length Min`, `Bwd Packet Length Mean`, `Bwd Packet Length Std`, `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Total`, `Fwd IAT Mean`, `Fwd IAT Std`, `Fwd IAT Max`, `Fwd IAT Min`, `Bwd IAT Total`, `Bwd IAT Mean`, `Bwd IAT Std`, `Bwd IAT Max`, `Bwd IAT Min`, `Fwd PSH Flags`, `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `Fwd Header Length`, `Bwd Header Length`, `Fwd Packets/s`, `Bwd Packets/s`, `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`, `Packet Length Std`, `Packet Length Variance`, `FIN Flag Count`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `ACK Flag Count`, `URG Flag Count`, `CWE Flag Count`, `ECE Flag Count`, `Down/Up Ratio`, `Average Packet Size`, `Avg Fwd Segment Size`, `Avg Bwd Segment Size`, `Fwd Header Length.1`, `Fwd Avg Bytes/Bulk`, `Fwd Avg Packets/Bulk`, `Fwd Avg Bulk Rate`, `Bwd Avg Bytes/Bulk`, `Bwd Avg Packets/Bulk`, `Bwd Avg Bulk Rate`, `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`, `Init_Win_bytes_forward`, `Init_Win_bytes_backward`, `act_data_pkt_fwd`, `min_seg_size_forward`, `Active Mean`, `Active Std`, `Active Max`, `Active Min`, `Idle Mean`, `Idle Std`, `Idle Max`, `Idle Min` — A SIEM alert carries no packet-level flow statistics; CICFlowMeter features need the packets. The generator emits Wazuh-format alerts only.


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
