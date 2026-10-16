"""Schema-safe telemetry -> detector feature mapping.

Every input that may reach the CNN or LSTM goes through an adapter in this
module.  An adapter never returns a bare dict or tensor: it returns a
:class:`MappingReport` recording, for each feature of the target schema,

* the value (or ``None`` when it could not be obtained),
* its provenance -- *native*, *derivable*, *approximated* or *unavailable* --
  together with the source fields and the formula used,
* whether it was *defaulted* (only ever a training-set constant) or rejected
  as *invalid* (wrong type, out of range, NaN/inf, unknown category).

The report carries a coverage ratio, the lists of missing / defaulted /
approximated / invalid features, the source type, the adapter version and an
overall status:

``mapped``
    every required feature is present and valid, and coverage meets the
    configured minimum -- inference may run and the verdict is authoritative.
``partial``
    every required feature is present, but coverage is below the minimum --
    inference runs only when the policy explicitly allows it, and the verdict
    is *never* authoritative.
``unsupported``
    the source cannot supply one or more required features (or is not a
    supported telemetry type at all) -- inference never runs.

The derivation tables below are also the data behind the capability matrix in
``docs/input_schemas.md`` (see :mod:`src.detection.capability_matrix`), so the
documentation and the running code cannot drift apart.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence

from pydantic import BaseModel, Field

from .feature_registry import (
    CICIDS2017_SCHEMA,
    NSLKDD_SCHEMA,
    REGISTRY_VERSION,
    DefaultPolicy,
    DetectorSchema,
    canonical_feature_name,
)

ADAPTER_VERSION = "1.0.0"


# --------------------------------------------------------------------------- #
# Vocabulary                                                                   #
# --------------------------------------------------------------------------- #


class SourceType(str, Enum):
    """Telemetry sources the adapters know about."""

    WAZUH_ALERT = "wazuh_alert"
    JOURNALCTL = "journalctl"
    OSQUERY = "osquery"
    TSHARK_FLOW = "tshark_flow"
    ENTERPRISE_GENERATOR = "enterprise_generator"
    DATASET_REPLAY = "dataset_replay"
    PRECOMPUTED = "precomputed_features"
    UNKNOWN = "unknown"


class ProvenanceClass(str, Enum):
    """How a source can supply a feature (capability-matrix vocabulary)."""

    NATIVE = "native"
    DERIVABLE = "derivable"
    APPROXIMATED = "approximated"
    UNAVAILABLE = "unavailable"


class ValueState(str, Enum):
    """What actually happened to one feature in one mapping."""

    OBSERVED = "observed"  # value obtained from the source (native/derived/approximated)
    DEFAULTED = "defaulted"  # training-set constant supplied (registry-approved only)
    MISSING = "missing"  # source could not supply it
    INVALID = "invalid"  # source supplied it, but it failed validation


class MappingStatus(str, Enum):
    MAPPED = "mapped"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"


class InsufficientFeatureMapping(ValueError):
    """Raised when a detector is asked to run on a mapping its policy rejects."""

    def __init__(self, report: "MappingReport") -> None:
        self.report = report
        super().__init__(
            f"{report.schema_id} mapping from {report.source.value} is {report.status.value}: {report.reason}"
        )


# --------------------------------------------------------------------------- #
# Report models                                                                #
# --------------------------------------------------------------------------- #


class FeatureProvenance(BaseModel):
    """Per-feature record of where a value came from."""

    feature: str
    state: ValueState
    capability: ProvenanceClass
    source_fields: list[str] = Field(default_factory=list)
    formula: str | None = None
    note: str | None = None


class MappingPolicy(BaseModel):
    """Operator-tunable gate between a mapping and a model."""

    min_coverage: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Minimum coverage for status 'mapped'. None = the schema's default.",
    )
    allow_partial_inference: bool = Field(
        default=False,
        description=(
            "Run the model on 'partial' mappings (missing non-required features are "
            "imputed with the training mean). Results are never authoritative."
        ),
    )

    def threshold_for(self, schema: DetectorSchema) -> float:
        return schema.default_min_coverage if self.min_coverage is None else float(self.min_coverage)

    def permits(self, report: "MappingReport") -> bool:
        if report.status is MappingStatus.MAPPED:
            return True
        if report.status is MappingStatus.PARTIAL:
            return self.allow_partial_inference
        return False

    @classmethod
    def from_settings(cls, settings: Any | None = None) -> "MappingPolicy":
        """Build from ``Settings`` (``DETECTION_MIN_FEATURE_COVERAGE`` /
        ``DETECTION_ALLOW_PARTIAL_INFERENCE``); falls back to defaults."""
        if settings is None:
            return cls()
        return cls(
            min_coverage=getattr(settings, "detection_min_feature_coverage", None),
            allow_partial_inference=bool(getattr(settings, "detection_allow_partial_inference", False)),
        )


class MappingReport(BaseModel):
    """Structured result of mapping one source record onto a detector schema."""

    schema_id: str
    schema_version: str
    registry_version: str = REGISTRY_VERSION
    source: SourceType
    source_record_id: str | None = None
    adapter: str
    adapter_version: str = ADAPTER_VERSION

    status: MappingStatus
    reason: str | None = None

    values: dict[str, float | str | None]
    provenance: dict[str, FeatureProvenance]

    coverage: float = Field(..., ge=0.0, le=1.0)
    min_coverage: float = Field(..., ge=0.0, le=1.0)
    missing_features: list[str] = Field(default_factory=list)
    defaulted_features: list[str] = Field(default_factory=list)
    approximated_features: list[str] = Field(default_factory=list)
    invalid_features: dict[str, str] = Field(default_factory=dict)
    required_failures: list[str] = Field(default_factory=list)
    imputed_features: list[str] = Field(
        default_factory=list,
        description="Features imputed with the training mean at inference time (partial mode only).",
    )

    @property
    def authoritative(self) -> bool:
        """Only a fully mapped record may back an authoritative verdict."""
        return self.status is MappingStatus.MAPPED

    def summary(self) -> dict[str, Any]:
        """Compact, checkpoint-safe summary carried downstream."""
        return {
            "schema_id": self.schema_id,
            "source": self.source.value,
            "adapter": self.adapter,
            "adapter_version": self.adapter_version,
            "mapping_status": self.status.value,
            "coverage": round(self.coverage, 4),
            "min_coverage": self.min_coverage,
            "missing_features": list(self.missing_features),
            "defaulted_features": list(self.defaulted_features),
            "approximated_features": list(self.approximated_features),
            "invalid_features": dict(self.invalid_features),
            "required_failures": list(self.required_failures),
            "imputed_features": list(self.imputed_features),
            "reason": self.reason,
        }


# --------------------------------------------------------------------------- #
# Derivation tables                                                            #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Derivation:
    """How one source supplies one feature."""

    capability: ProvenanceClass
    inputs: tuple[str, ...]
    formula: str
    compute: Callable[[Any], Any]
    limitation: str = ""


@dataclass(frozen=True)
class SourceAdapterSpec:
    """Everything the capability matrix needs to know about one source/schema pair."""

    source: SourceType
    schema_id: str
    adapter: str
    derivations: Mapping[str, Derivation]
    unavailable_reason: str
    unavailable_overrides: Mapping[str, str] | None = None

    def capability(self, feature: str) -> ProvenanceClass:
        d = self.derivations.get(feature)
        return d.capability if d is not None else ProvenanceClass.UNAVAILABLE

    def reason_unavailable(self, feature: str) -> str:
        if self.unavailable_overrides and feature in self.unavailable_overrides:
            return self.unavailable_overrides[feature]
        return self.unavailable_reason


# ---- NetworkFlow (tshark) helpers -----------------------------------------


def _flow_proto(flow: Any) -> str:
    proto = getattr(flow, "protocol", None)
    return getattr(proto, "value", proto) or "other"


def _safe_div(numerator: float, denominator: float) -> float | None:
    return None if denominator == 0 else numerator / denominator


# NSL-KDD 'service' names keyed by (protocol, destination port).  Taken from
# the KDD'99 / Bro service naming; unmapped TCP/UDP ports become 'other'.
_TCP_SERVICES: dict[int, str] = {
    7: "echo", 9: "discard", 11: "systat", 13: "daytime", 15: "netstat", 20: "ftp_data",
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 42: "name", 43: "whois",
    53: "domain", 57: "mtp", 70: "gopher", 79: "finger", 80: "http", 95: "supdup",
    101: "hostnames", 102: "iso_tsap", 105: "csnet_ns", 109: "pop_2", 110: "pop_3",
    111: "sunrpc", 113: "auth", 117: "uucp_path", 119: "nntp", 137: "netbios_ns",
    138: "netbios_dgm", 139: "netbios_ssn", 143: "imap4", 150: "sql_net", 175: "vmnet",
    179: "bgp", 194: "IRC", 210: "Z39_50", 245: "link", 389: "ldap", 443: "http_443",
    512: "exec", 513: "login", 514: "shell", 515: "printer", 530: "courier", 540: "uucp",
    543: "klogin", 544: "kshell", 8001: "http_8001",
}
_UDP_SERVICES: dict[int, str] = {53: "domain_u", 69: "tftp_u", 123: "ntp_u"}


def nslkdd_service_for(protocol: str | None, port: Any) -> str | None:
    """Approximate the NSL-KDD 'service' from protocol + destination port.

    Returns None for ICMP (service depends on the ICMP type, which flows do
    not carry) and for unknown protocols.
    """
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return None
    proto = (protocol or "").lower()
    if proto in ("tcp", "6"):
        if 6000 <= port_int <= 6063:
            return "X11"
        return _TCP_SERVICES.get(port_int, "other")
    if proto in ("udp", "17"):
        return _UDP_SERVICES.get(port_int, "other")
    return None


def nslkdd_protocol_for(protocol: Any) -> str | None:
    proto = str(getattr(protocol, "value", protocol) or "").strip().lower()
    return {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "icmp": "icmp", "1": "icmp"}.get(proto)


def nslkdd_flag_for(flow: Any) -> str | None:
    """Approximate the Bro ``conn_state`` flag from aggregate TCP flag counts.

    NetworkFlow keeps per-flow flag *counts*, not the per-direction handshake
    sequence Bro uses, so RSTO/RSTR (which side reset) and S2/S3 (which side
    closed) cannot be distinguished; those fold into RSTO and S1.
    """
    proto = _flow_proto(flow)
    if proto in ("udp", "icmp"):
        return "SF"
    if proto != "tcp":
        return None
    syn, fin, rst = flow.syn_count, flow.fin_count, flow.rst_count
    fwd, bwd = flow.fwd_packet_count, flow.bwd_packet_count
    payload = getattr(flow, "subflow_fwd_bytes", 0) + getattr(flow, "subflow_bwd_bytes", 0)
    if syn == 0:
        return "OTH"
    if bwd == 0 and rst == 0:
        return "S0"
    if rst > 0 and payload == 0:
        return "REJ"
    if rst > 0:
        return "RSTO"
    if fin > 0:
        return "SF"
    return "S1"


_SERROR_FLAGS = {"S0", "S1", "S2", "S3"}
_RERROR_FLAGS = {"REJ"}


@dataclass(frozen=True)
class _ConnSummary:
    """Per-connection facts needed for NSL-KDD window features."""

    start: float
    dst_ip: str
    src_port: int
    service: str | None
    flag: str | None


def _summarise(flow: Any) -> _ConnSummary:
    start = getattr(flow, "start_time", None)
    ts = start.timestamp() if isinstance(start, datetime) else float(start or 0.0)
    return _ConnSummary(
        start=ts,
        dst_ip=str(getattr(flow, "dst_ip", "")),
        src_port=int(getattr(flow, "src_port", 0) or 0),
        service=nslkdd_service_for(_flow_proto(flow), getattr(flow, "dst_port", None)),
        flag=nslkdd_flag_for(flow),
    )


class FlowHistory:
    """Recent connections for NSL-KDD 'traffic' (2 s) and 'host' (100) features.

    The KDD extractor computes these over *all* connections seen by the
    sensor, so a history is only meaningful when it holds every flow captured
    on that sensor in order.  ``complete=False`` (the default for a fresh
    history) makes the window features 'approximated' rather than 'derivable'
    until the history has filled.
    """

    TIME_WINDOW_SECONDS = 2.0
    HOST_WINDOW = 100

    def __init__(self, maxlen: int = HOST_WINDOW) -> None:
        self._items: deque[_ConnSummary] = deque(maxlen=maxlen)

    def add(self, flow: Any) -> None:
        self._items.append(_summarise(flow))

    def extend(self, flows: Iterable[Any]) -> None:
        for flow in flows:
            self.add(flow)

    def __len__(self) -> int:
        return len(self._items)

    def snapshot(self) -> list[_ConnSummary]:
        return list(self._items)


def _window_features(current: _ConnSummary, history: list[_ConnSummary]) -> dict[str, float]:
    """Compute the 19 NSL-KDD traffic + host window features.

    ``history`` holds prior connections (oldest first) and excludes
    ``current``; the KDD definitions include the current connection.
    """
    conns = history + [current]

    recent = [c for c in conns if current.start - c.start <= FlowHistory.TIME_WINDOW_SECONDS and c.start <= current.start]
    same_host = [c for c in recent if c.dst_ip == current.dst_ip]
    same_srv = [c for c in recent if c.service == current.service]

    def frac(items: list[_ConnSummary], predicate: Callable[[_ConnSummary], bool]) -> float:
        return (sum(1 for c in items if predicate(c)) / len(items)) if items else 0.0

    out: dict[str, float] = {
        "count": float(len(same_host)),
        "srv_count": float(len(same_srv)),
        "serror_rate": frac(same_host, lambda c: c.flag in _SERROR_FLAGS),
        "srv_serror_rate": frac(same_srv, lambda c: c.flag in _SERROR_FLAGS),
        "rerror_rate": frac(same_host, lambda c: c.flag in _RERROR_FLAGS),
        "srv_rerror_rate": frac(same_srv, lambda c: c.flag in _RERROR_FLAGS),
        "same_srv_rate": frac(same_host, lambda c: c.service == current.service),
        "diff_srv_rate": frac(same_host, lambda c: c.service != current.service),
        "srv_diff_host_rate": frac(same_srv, lambda c: c.dst_ip != current.dst_ip),
    }

    last100 = conns[-FlowHistory.HOST_WINDOW:]
    host = [c for c in last100 if c.dst_ip == current.dst_ip]
    host_srv = [c for c in last100 if c.service == current.service]
    out.update(
        {
            "dst_host_count": float(min(len(host), 255)),
            "dst_host_srv_count": float(min(len(host_srv), 255)),
            "dst_host_same_srv_rate": frac(host, lambda c: c.service == current.service),
            "dst_host_diff_srv_rate": frac(host, lambda c: c.service != current.service),
            "dst_host_same_src_port_rate": frac(host_srv, lambda c: c.src_port == current.src_port),
            "dst_host_srv_diff_host_rate": frac(host_srv, lambda c: c.dst_ip != current.dst_ip),
            "dst_host_serror_rate": frac(host, lambda c: c.flag in _SERROR_FLAGS),
            "dst_host_srv_serror_rate": frac(host_srv, lambda c: c.flag in _SERROR_FLAGS),
            "dst_host_rerror_rate": frac(host, lambda c: c.flag in _RERROR_FLAGS),
            "dst_host_srv_rerror_rate": frac(host_srv, lambda c: c.flag in _RERROR_FLAGS),
        }
    )
    return out


@dataclass(frozen=True)
class _FlowCtx:
    """What a flow -> NSL-KDD derivation sees."""

    flow: Any
    window: dict[str, float] | None


# ---- tshark NetworkFlow -> CICIDS2017 ---------------------------------------

_D, _A, _N = ProvenanceClass.DERIVABLE, ProvenanceClass.APPROXIMATED, ProvenanceClass.NATIVE


def _f(attr: str) -> Callable[[Any], Any]:
    return lambda flow: getattr(flow, attr)


def _dur_s(flow: Any) -> float:
    return float(flow.duration)


def _payload_total(flow: Any) -> float:
    return float(flow.subflow_fwd_bytes + flow.subflow_bwd_bytes)


def _total_packets(flow: Any) -> int:
    return int(flow.fwd_packet_count + flow.bwd_packet_count)


def _flow_iat_mean(flow: Any) -> float | None:
    n = _total_packets(flow)
    if n <= 1:
        return 0.0  # CICFlowMeter emits 0 for single-packet flows
    return _dur_s(flow) * 1_000_000 / (n - 1)


def _iat_total(mean_attr: str, count_attr: str) -> Callable[[Any], float]:
    def compute(flow: Any) -> float:
        n = getattr(flow, count_attr)
        return float(getattr(flow, mean_attr)) * max(n - 1, 0)

    return compute


def _init_win(attr: str, count_attr: str) -> Callable[[Any], float]:
    def compute(flow: Any) -> float:
        if _flow_proto(flow) != "tcp" or getattr(flow, count_attr) == 0:
            return -1.0  # CICFlowMeter convention: no TCP packet seen in that direction
        return float(getattr(flow, attr))

    return compute


_ACTIVE_IDLE_NOTE = (
    "FlowAssembler splits activity on gaps > 5 s (CICFlowMeter's default activity "
    "timeout) but sums inter-arrival gaps instead of tracking sub-flow boundaries."
)
_FLAG_NOTE = (
    "Counted over both directions by FlowAssembler; CICFlowMeter-V3 (used for "
    "CICIDS2017) has known direction/counting inconsistencies for these flags."
)

TSHARK_CICIDS_DERIVATIONS: dict[str, Derivation] = {
    "Destination Port": Derivation(_N, ("dst_port",), "dst_port", _f("dst_port")),
    "Flow Duration": Derivation(_D, ("duration",), "duration_seconds * 1e6", lambda fl: _dur_s(fl) * 1_000_000),
    "Total Fwd Packets": Derivation(_N, ("fwd_packet_count",), "fwd_packet_count", _f("fwd_packet_count")),
    "Total Backward Packets": Derivation(_N, ("bwd_packet_count",), "bwd_packet_count", _f("bwd_packet_count")),
    "Total Length of Fwd Packets": Derivation(
        _D, ("subflow_fwd_bytes",), "sum of forward transport-payload lengths", _f("subflow_fwd_bytes"),
        "NetworkFlow.fwd_byte_count is frame length; the payload sum is used to match CICFlowMeter.",
    ),
    "Total Length of Bwd Packets": Derivation(
        _D, ("subflow_bwd_bytes",), "sum of backward transport-payload lengths", _f("subflow_bwd_bytes"),
    ),
    "Fwd Packet Length Mean": Derivation(
        _D, ("subflow_fwd_bytes", "fwd_packet_count"), "subflow_fwd_bytes / fwd_packet_count (0 if no packets)",
        lambda fl: _safe_div(fl.subflow_fwd_bytes, fl.fwd_packet_count) or 0.0,
    ),
    "Bwd Packet Length Mean": Derivation(
        _D, ("subflow_bwd_bytes", "bwd_packet_count"), "subflow_bwd_bytes / bwd_packet_count (0 if no packets)",
        lambda fl: _safe_div(fl.subflow_bwd_bytes, fl.bwd_packet_count) or 0.0,
    ),
    "Flow Bytes/s": Derivation(
        _D, ("subflow_fwd_bytes", "subflow_bwd_bytes", "duration"), "payload_bytes / duration_seconds",
        lambda fl: _safe_div(_payload_total(fl), _dur_s(fl)),
        "Undefined (missing) for zero-duration flows; CICIDS2017 stores Infinity there.",
    ),
    "Flow Packets/s": Derivation(
        _D, ("fwd_packet_count", "bwd_packet_count", "duration"), "total_packets / duration_seconds",
        lambda fl: _safe_div(_total_packets(fl), _dur_s(fl)),
        "Undefined (missing) for zero-duration flows.",
    ),
    "Flow IAT Mean": Derivation(
        _D, ("duration", "fwd_packet_count", "bwd_packet_count"), "duration_us / (total_packets - 1)", _flow_iat_mean,
    ),
    "Fwd IAT Total": Derivation(
        _D, ("fwd_iat_mean", "fwd_packet_count"), "fwd_iat_mean * (fwd_packet_count - 1)",
        _iat_total("fwd_iat_mean", "fwd_packet_count"),
    ),
    "Fwd IAT Mean": Derivation(_N, ("fwd_iat_mean",), "fwd_iat_mean (us)", _f("fwd_iat_mean")),
    "Fwd IAT Std": Derivation(_N, ("fwd_iat_std",), "fwd_iat_std (us, population std)", _f("fwd_iat_std")),
    "Fwd IAT Max": Derivation(_N, ("fwd_iat_max",), "fwd_iat_max (us)", _f("fwd_iat_max")),
    "Fwd IAT Min": Derivation(_N, ("fwd_iat_min",), "fwd_iat_min (us)", _f("fwd_iat_min")),
    "Bwd IAT Total": Derivation(
        _D, ("bwd_iat_mean", "bwd_packet_count"), "bwd_iat_mean * (bwd_packet_count - 1)",
        _iat_total("bwd_iat_mean", "bwd_packet_count"),
    ),
    "Bwd IAT Mean": Derivation(_N, ("bwd_iat_mean",), "bwd_iat_mean (us)", _f("bwd_iat_mean")),
    "Bwd IAT Std": Derivation(_N, ("bwd_iat_std",), "bwd_iat_std (us, population std)", _f("bwd_iat_std")),
    "Bwd IAT Max": Derivation(_N, ("bwd_iat_max",), "bwd_iat_max (us)", _f("bwd_iat_max")),
    "Bwd IAT Min": Derivation(_N, ("bwd_iat_min",), "bwd_iat_min (us)", _f("bwd_iat_min")),
    "Fwd Packets/s": Derivation(
        _D, ("fwd_packet_count", "duration"), "fwd_packet_count / duration_seconds",
        lambda fl: _safe_div(fl.fwd_packet_count, _dur_s(fl)),
    ),
    "Bwd Packets/s": Derivation(
        _D, ("bwd_packet_count", "duration"), "bwd_packet_count / duration_seconds",
        lambda fl: _safe_div(fl.bwd_packet_count, _dur_s(fl)),
    ),
    "Packet Length Mean": Derivation(
        _D, ("subflow_fwd_bytes", "subflow_bwd_bytes", "fwd_packet_count", "bwd_packet_count"),
        "payload_bytes / total_packets", lambda fl: _safe_div(_payload_total(fl), _total_packets(fl)),
    ),
    "FIN Flag Count": Derivation(_A, ("fin_count",), "fin_count", _f("fin_count"), _FLAG_NOTE),
    "SYN Flag Count": Derivation(_A, ("syn_count",), "syn_count", _f("syn_count"), _FLAG_NOTE),
    "RST Flag Count": Derivation(_A, ("rst_count",), "rst_count", _f("rst_count"), _FLAG_NOTE),
    "PSH Flag Count": Derivation(_A, ("psh_count",), "psh_count", _f("psh_count"), _FLAG_NOTE),
    "ACK Flag Count": Derivation(_A, ("ack_count",), "ack_count", _f("ack_count"), _FLAG_NOTE),
    "URG Flag Count": Derivation(_A, ("urg_count",), "urg_count", _f("urg_count"), _FLAG_NOTE),
    "Down/Up Ratio": Derivation(
        _D, ("bwd_packet_count", "fwd_packet_count"), "floor(bwd_packet_count / fwd_packet_count)",
        lambda fl: float(fl.bwd_packet_count // fl.fwd_packet_count) if fl.fwd_packet_count else None,
    ),
    "Average Packet Size": Derivation(
        _D, ("subflow_fwd_bytes", "subflow_bwd_bytes", "fwd_packet_count", "bwd_packet_count"),
        "payload_bytes / total_packets", lambda fl: _safe_div(_payload_total(fl), _total_packets(fl)),
    ),
    "Avg Fwd Segment Size": Derivation(
        _D, ("subflow_fwd_bytes", "fwd_packet_count"), "subflow_fwd_bytes / fwd_packet_count (0 if no packets)",
        lambda fl: _safe_div(fl.subflow_fwd_bytes, fl.fwd_packet_count) or 0.0,
    ),
    "Avg Bwd Segment Size": Derivation(
        _D, ("subflow_bwd_bytes", "bwd_packet_count"), "subflow_bwd_bytes / bwd_packet_count (0 if no packets)",
        lambda fl: _safe_div(fl.subflow_bwd_bytes, fl.bwd_packet_count) or 0.0,
    ),
    "Subflow Fwd Packets": Derivation(
        _A, ("subflow_fwd_packets",), "subflow_fwd_packets", _f("subflow_fwd_packets"),
        "FlowAssembler treats the whole flow as one sub-flow; CICFlowMeter averages over detected sub-flows.",
    ),
    "Subflow Fwd Bytes": Derivation(
        _A, ("subflow_fwd_bytes",), "subflow_fwd_bytes", _f("subflow_fwd_bytes"),
        "Whole flow treated as a single sub-flow.",
    ),
    "Subflow Bwd Packets": Derivation(
        _A, ("subflow_bwd_packets",), "subflow_bwd_packets", _f("subflow_bwd_packets"),
        "Whole flow treated as a single sub-flow.",
    ),
    "Subflow Bwd Bytes": Derivation(
        _A, ("subflow_bwd_bytes",), "subflow_bwd_bytes", _f("subflow_bwd_bytes"),
        "Whole flow treated as a single sub-flow.",
    ),
    "Init_Win_bytes_forward": Derivation(
        _A, ("init_win_bytes_fwd", "protocol", "fwd_packet_count"),
        "init_win_bytes_fwd for TCP; -1 when no forward TCP packet was seen",
        _init_win("init_win_bytes_fwd", "fwd_packet_count"),
        "FlowAssembler stores 0 for 'not seen'; mapped back to CICFlowMeter's -1 from the packet count.",
    ),
    "Init_Win_bytes_backward": Derivation(
        _A, ("init_win_bytes_bwd", "protocol", "bwd_packet_count"),
        "init_win_bytes_bwd for TCP; -1 when no backward TCP packet was seen",
        _init_win("init_win_bytes_bwd", "bwd_packet_count"),
        "FlowAssembler stores 0 for 'not seen'; mapped back to CICFlowMeter's -1 from the packet count.",
    ),
}
for _name, _attr in (
    ("Active Mean", "active_mean"), ("Active Std", "active_std"), ("Active Max", "active_max"),
    ("Active Min", "active_min"), ("Idle Mean", "idle_mean"), ("Idle Std", "idle_std"),
    ("Idle Max", "idle_max"), ("Idle Min", "idle_min"),
):
    TSHARK_CICIDS_DERIVATIONS[_name] = Derivation(_A, (_attr,), f"{_attr} (us)", _f(_attr), _ACTIVE_IDLE_NOTE)

_TSHARK_CICIDS_UNAVAILABLE = {
    **{
        name: "FlowAssembler does not retain per-packet lengths, so max/min/std cannot be recovered."
        for name in (
            "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Std",
            "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Std",
            "Min Packet Length", "Max Packet Length", "Packet Length Std", "Packet Length Variance",
        )
    },
    **{
        name: "Needs inter-arrival times over the merged packet sequence; only per-direction IATs are kept."
        for name in ("Flow IAT Std", "Flow IAT Max", "Flow IAT Min")
    },
    "Fwd PSH Flags": "Flag counts are aggregated over both directions.",
    "Fwd URG Flags": "Flag counts are aggregated over both directions.",
    "Fwd Header Length": "Per-packet header lengths are not captured.",
    "Bwd Header Length": "Per-packet header lengths are not captured.",
    "Fwd Header Length.1": "Per-packet header lengths are not captured.",
    "CWE Flag Count": "tshark field export does not include the CWR flag.",
    "ECE Flag Count": "tshark field export does not include the ECE flag.",
    "act_data_pkt_fwd": "Count of forward packets with payload is not retained.",
    "min_seg_size_forward": "Minimum forward segment size is not retained.",
    "Bwd PSH Flags": "Not captured; constant 0 in training so the training constant is used.",
    "Bwd URG Flags": "Not captured; constant 0 in training so the training constant is used.",
    **{
        name: (
            "FlowAssembler hard-codes 0 instead of computing bulk statistics; constant 0 in "
            "training so the training constant is used."
        )
        for name in (
            "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
            "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
        )
    },
}


# ---- tshark NetworkFlow -> NSL-KDD ------------------------------------------

def _win(name: str) -> Callable[[_FlowCtx], Any]:
    return lambda ctx: None if ctx.window is None else ctx.window[name]


_WINDOW_NOTE = (
    "Requires the sensor's complete, ordered flow history (FlowHistory); KDD "
    "computes this over every connection the sensor saw."
)
_WINDOW_APPROX_NOTE = _WINDOW_NOTE + " Depends on the approximated 'service'/'flag'."

TSHARK_NSLKDD_DERIVATIONS: dict[str, Derivation] = {
    "duration": Derivation(_N, ("duration",), "duration (s)", lambda c: float(c.flow.duration)),
    "protocol_type": Derivation(_N, ("protocol",), "protocol (tcp/udp/icmp)", lambda c: nslkdd_protocol_for(c.flow.protocol)),
    "service": Derivation(
        _A, ("protocol", "dst_port"), "KDD service name for (protocol, dst_port); unmapped ports -> 'other'",
        lambda c: nslkdd_service_for(_flow_proto(c.flow), c.flow.dst_port),
        "Bro identified services by port; KDD's 'private' vs 'other' split cannot be reproduced; ICMP needs the ICMP type.",
    ),
    "flag": Derivation(
        _A, ("syn_count", "fin_count", "rst_count", "fwd_packet_count", "bwd_packet_count"),
        "conn_state heuristic from aggregate TCP flag counts (SF/S0/S1/REJ/RSTO/OTH)",
        lambda c: nslkdd_flag_for(c.flow),
        "Direction of RST/FIN is not retained, so RSTR/RSTOS0/S2/S3/SH are folded into RSTO/S1.",
    ),
    "src_bytes": Derivation(_D, ("subflow_fwd_bytes",), "sum of forward payload bytes", lambda c: float(c.flow.subflow_fwd_bytes)),
    "dst_bytes": Derivation(_D, ("subflow_bwd_bytes",), "sum of backward payload bytes", lambda c: float(c.flow.subflow_bwd_bytes)),
    "land": Derivation(
        _D, ("src_ip", "dst_ip", "src_port", "dst_port"), "1 if src_ip == dst_ip and src_port == dst_port else 0",
        lambda c: 1.0 if (c.flow.src_ip == c.flow.dst_ip and c.flow.src_port == c.flow.dst_port) else 0.0,
    ),
    "urgent": Derivation(
        _A, ("urg_count",), "urg_count", lambda c: float(c.flow.urg_count),
        "KDD counts urgent packets per connection; URG flags are counted over both directions.",
    ),
    "count": Derivation(_D, ("dst_ip", "start_time", "FlowHistory"), "same-host connections in the last 2 s", _win("count"), _WINDOW_NOTE),
    "dst_host_count": Derivation(
        _D, ("dst_ip", "FlowHistory"), "same-host connections among the last 100", _win("dst_host_count"), _WINDOW_NOTE,
    ),
}
for _name, _formula in (
    ("srv_count", "same-service connections in the last 2 s"),
    ("serror_rate", "SYN-error (S0-S3) fraction of 'count' connections"),
    ("srv_serror_rate", "SYN-error fraction of 'srv_count' connections"),
    ("rerror_rate", "REJ fraction of 'count' connections"),
    ("srv_rerror_rate", "REJ fraction of 'srv_count' connections"),
    ("same_srv_rate", "same-service fraction of 'count' connections"),
    ("diff_srv_rate", "different-service fraction of 'count' connections"),
    ("srv_diff_host_rate", "different-host fraction of 'srv_count' connections"),
    ("dst_host_srv_count", "same-service connections among the last 100"),
    ("dst_host_same_srv_rate", "same-service fraction of dst_host_count"),
    ("dst_host_diff_srv_rate", "different-service fraction of dst_host_count"),
    ("dst_host_same_src_port_rate", "same-source-port fraction of dst_host_srv_count"),
    ("dst_host_srv_diff_host_rate", "different-host fraction of dst_host_srv_count"),
    ("dst_host_serror_rate", "SYN-error fraction of dst_host_count"),
    ("dst_host_srv_serror_rate", "SYN-error fraction of dst_host_srv_count"),
    ("dst_host_rerror_rate", "REJ fraction of dst_host_count"),
    ("dst_host_srv_rerror_rate", "REJ fraction of dst_host_srv_count"),
):
    TSHARK_NSLKDD_DERIVATIONS[_name] = Derivation(
        _A, ("dst_ip", "src_port", "service", "flag", "FlowHistory"), _formula, _win(_name), _WINDOW_APPROX_NOTE,
    )

_CONTENT_REASON = "Content feature: needs payload/host-audit inspection of the session; flows carry no payload."
_TSHARK_NSLKDD_UNAVAILABLE = {
    "wrong_fragment": "IP fragment validity is not exported by the tshark field capture.",
    "num_outbound_cmds": "Content feature; constant 0 in training so the training constant is used.",
    **{
        name: _CONTENT_REASON
        for name in (
            "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell", "su_attempted",
            "num_root", "num_file_creations", "num_shells", "num_access_files", "is_host_login",
            "is_guest_login",
        )
    },
}


# ---- SIEM alerts (Wazuh / enterprise generator) -----------------------------


def _alert_data(alert: Any) -> dict[str, Any]:
    full = getattr(alert, "full_log", None) or {}
    data = full.get("data") if isinstance(full, dict) else None
    return data if isinstance(data, dict) else {}


def _alert_proto(alert: Any) -> str | None:
    return nslkdd_protocol_for(_alert_data(alert).get("protocol"))


def _alert_dstport(alert: Any) -> Any:
    return _alert_data(alert).get("dstport")


_ALERT_PROTOCOL_NOTE = (
    "Only firewall/network decoders (e.g. iptables) populate data.protocol; one "
    "alert is not one connection, so this describes the alerting event, not a KDD record."
)

ALERT_NSLKDD_DERIVATIONS: dict[str, Derivation] = {
    "protocol_type": Derivation(
        _A, ("full_log.data.protocol",), "lower(data.protocol) when tcp/udp/icmp", lambda a: _alert_proto(a), _ALERT_PROTOCOL_NOTE,
    ),
    "service": Derivation(
        _A, ("full_log.data.protocol", "full_log.data.dstport"), "KDD service name for (data.protocol, data.dstport)",
        lambda a: nslkdd_service_for(_alert_data(a).get("protocol"), _alert_dstport(a)) if _alert_dstport(a) else None,
        _ALERT_PROTOCOL_NOTE,
    ),
}
ALERT_CICIDS_DERIVATIONS: dict[str, Derivation] = {
    "Destination Port": Derivation(
        _A, ("full_log.data.dstport",), "int(data.dstport)",
        lambda a: _alert_dstport(a), _ALERT_PROTOCOL_NOTE,
    ),
}

_ALERT_UNAVAILABLE_NSL = (
    "A SIEM alert is a rule match on a log line, not a connection record: it has no "
    "connection duration, byte counts, connection state or connection window. Wazuh "
    "fields such as rule.level or a source IP are not substitutes (the previous "
    "severity->'hot' and IP-presence->'count' mappings were semantically invalid)."
)
_ALERT_UNAVAILABLE_CIC = (
    "A SIEM alert carries no packet-level flow statistics; CICFlowMeter features need the packets."
)

# ---- osquery / journalctl ---------------------------------------------------


def _osq(row_key: str) -> Callable[[Any], Any]:
    return lambda event: (getattr(event, "raw", None) or {}).get(row_key) if getattr(event, "event_type", "") == "network" else None


OSQUERY_NSLKDD_DERIVATIONS: dict[str, Derivation] = {
    "protocol_type": Derivation(
        _A, ("process_open_sockets.protocol",), "IANA protocol number 6/17/1 -> tcp/udp/icmp",
        lambda e: nslkdd_protocol_for(_osq("protocol")(e)),
        "A socket-table snapshot, not a completed connection.",
    ),
    "service": Derivation(
        _A, ("process_open_sockets.protocol", "process_open_sockets.remote_port"),
        "KDD service name for (protocol, remote_port)",
        lambda e: nslkdd_service_for(_osq("protocol")(e), _osq("remote_port")(e)) if _osq("remote_port")(e) else None,
        "A socket-table snapshot, not a completed connection.",
    ),
}
OSQUERY_CICIDS_DERIVATIONS: dict[str, Derivation] = {
    "Destination Port": Derivation(
        _A, ("process_open_sockets.remote_port",), "int(remote_port)", _osq("remote_port"),
        "Socket table snapshot; the remote port of an outbound socket.",
    ),
}
_OSQUERY_REASON = (
    "osquery's process/socket tables are point-in-time snapshots with no byte, packet, "
    "timing or connection-state counters."
)
_JOURNALCTL_REASON = "journald entries are free-text log messages with no network-connection fields."


# ---- dataset replay -----------------------------------------------------------

def _record_field(name: str) -> Callable[[Mapping[str, Any]], Any]:
    return lambda record: record.get(name)


def _native_table(schema: DetectorSchema) -> dict[str, Derivation]:
    return {
        spec.name: Derivation(_N, (spec.name,), f"record[{spec.name!r}]", _record_field(spec.name))
        for spec in schema.features
    }


# ---- registry of (source, schema) adapters ------------------------------------

ADAPTERS: dict[tuple[SourceType, str], SourceAdapterSpec] = {
    (SourceType.DATASET_REPLAY, "nslkdd_41"): SourceAdapterSpec(
        SourceType.DATASET_REPLAY, "nslkdd_41", "map_nslkdd_record", _native_table(NSLKDD_SCHEMA),
        "Column absent from the replayed record.",
    ),
    (SourceType.DATASET_REPLAY, "cicids2017_78"): SourceAdapterSpec(
        SourceType.DATASET_REPLAY, "cicids2017_78", "map_cicids_record", _native_table(CICIDS2017_SCHEMA),
        "Column absent from the replayed record.",
    ),
    (SourceType.PRECOMPUTED, "nslkdd_41"): SourceAdapterSpec(
        SourceType.PRECOMPUTED, "nslkdd_41", "map_nslkdd_record", _native_table(NSLKDD_SCHEMA),
        "Key absent from the caller-supplied feature dict.",
    ),
    (SourceType.PRECOMPUTED, "cicids2017_78"): SourceAdapterSpec(
        SourceType.PRECOMPUTED, "cicids2017_78", "map_cicids_record", _native_table(CICIDS2017_SCHEMA),
        "Key absent from the caller-supplied feature dict.",
    ),
    (SourceType.TSHARK_FLOW, "cicids2017_78"): SourceAdapterSpec(
        SourceType.TSHARK_FLOW, "cicids2017_78", "map_flow_to_cicids", TSHARK_CICIDS_DERIVATIONS,
        "Not computed by FlowAssembler.", _TSHARK_CICIDS_UNAVAILABLE,
    ),
    (SourceType.TSHARK_FLOW, "nslkdd_41"): SourceAdapterSpec(
        SourceType.TSHARK_FLOW, "nslkdd_41", "map_flow_to_nslkdd", TSHARK_NSLKDD_DERIVATIONS,
        "Not obtainable from flow records.", _TSHARK_NSLKDD_UNAVAILABLE,
    ),
    (SourceType.WAZUH_ALERT, "nslkdd_41"): SourceAdapterSpec(
        SourceType.WAZUH_ALERT, "nslkdd_41", "map_alert_to_nslkdd", ALERT_NSLKDD_DERIVATIONS, _ALERT_UNAVAILABLE_NSL,
    ),
    (SourceType.WAZUH_ALERT, "cicids2017_78"): SourceAdapterSpec(
        SourceType.WAZUH_ALERT, "cicids2017_78", "map_alert_to_cicids", ALERT_CICIDS_DERIVATIONS, _ALERT_UNAVAILABLE_CIC,
    ),
    (SourceType.ENTERPRISE_GENERATOR, "nslkdd_41"): SourceAdapterSpec(
        SourceType.ENTERPRISE_GENERATOR, "nslkdd_41", "map_alert_to_nslkdd", ALERT_NSLKDD_DERIVATIONS,
        _ALERT_UNAVAILABLE_NSL + " The generator emits Wazuh-format alerts only.",
    ),
    (SourceType.ENTERPRISE_GENERATOR, "cicids2017_78"): SourceAdapterSpec(
        SourceType.ENTERPRISE_GENERATOR, "cicids2017_78", "map_alert_to_cicids", ALERT_CICIDS_DERIVATIONS,
        _ALERT_UNAVAILABLE_CIC + " The generator emits Wazuh-format alerts only.",
    ),
    (SourceType.OSQUERY, "nslkdd_41"): SourceAdapterSpec(
        SourceType.OSQUERY, "nslkdd_41", "map_log_event", OSQUERY_NSLKDD_DERIVATIONS, _OSQUERY_REASON,
    ),
    (SourceType.OSQUERY, "cicids2017_78"): SourceAdapterSpec(
        SourceType.OSQUERY, "cicids2017_78", "map_log_event", OSQUERY_CICIDS_DERIVATIONS, _OSQUERY_REASON,
    ),
    (SourceType.JOURNALCTL, "nslkdd_41"): SourceAdapterSpec(
        SourceType.JOURNALCTL, "nslkdd_41", "map_log_event", {}, _JOURNALCTL_REASON,
    ),
    (SourceType.JOURNALCTL, "cicids2017_78"): SourceAdapterSpec(
        SourceType.JOURNALCTL, "cicids2017_78", "map_log_event", {}, _JOURNALCTL_REASON,
    ),
}

# Sources documented in the capability matrix (PRECOMPUTED is an API contract,
# not a telemetry source, and is described separately).
MATRIX_SOURCES: tuple[SourceType, ...] = (
    SourceType.WAZUH_ALERT,
    SourceType.JOURNALCTL,
    SourceType.OSQUERY,
    SourceType.TSHARK_FLOW,
    SourceType.ENTERPRISE_GENERATOR,
    SourceType.DATASET_REPLAY,
)


# --------------------------------------------------------------------------- #
# Core mapping engine                                                          #
# --------------------------------------------------------------------------- #


def _schema(schema_id: str) -> DetectorSchema:
    return {NSLKDD_SCHEMA.schema_id: NSLKDD_SCHEMA, CICIDS2017_SCHEMA.schema_id: CICIDS2017_SCHEMA}[schema_id]


def build_report(
    *,
    schema: DetectorSchema,
    source: SourceType,
    adapter: str,
    raw_values: Mapping[str, Any],
    provenance_hint: Mapping[str, tuple[ProvenanceClass, tuple[str, ...], str | None, str | None]],
    policy: MappingPolicy | None = None,
    source_record_id: str | None = None,
    unsupported_reason: str | None = None,
    unavailable_reason: Callable[[str], str] | None = None,
) -> MappingReport:
    """Validate raw adapter output against ``schema`` and classify the result.

    ``raw_values`` maps canonical feature names to whatever the adapter could
    obtain (absent / ``None`` means "could not obtain").  Nothing is filled in
    here except registry-approved training constants.
    """
    policy = policy or MappingPolicy()
    min_cov = policy.threshold_for(schema)

    values: dict[str, float | str | None] = {}
    provenance: dict[str, FeatureProvenance] = {}
    missing: list[str] = []
    defaulted: list[str] = []
    approximated: list[str] = []
    invalid: dict[str, str] = {}

    for spec in schema.features:
        hint = provenance_hint.get(spec.name)
        capability = hint[0] if hint else ProvenanceClass.UNAVAILABLE
        fields = list(hint[1]) if hint else []
        formula = hint[2] if hint else None
        note = hint[3] if hint else None

        raw = raw_values.get(spec.name)
        if raw is not None:
            ok, normalised, problem = spec.validate(raw)
            if ok:
                values[spec.name] = normalised
                provenance[spec.name] = FeatureProvenance(
                    feature=spec.name, state=ValueState.OBSERVED, capability=capability,
                    source_fields=fields, formula=formula, note=note or None,
                )
                if capability is ProvenanceClass.APPROXIMATED:
                    approximated.append(spec.name)
                continue
            invalid[spec.name] = problem
            values[spec.name] = None
            provenance[spec.name] = FeatureProvenance(
                feature=spec.name, state=ValueState.INVALID, capability=capability,
                source_fields=fields, formula=formula, note=problem,
            )
            continue

        if spec.default_policy is DefaultPolicy.TRAINING_CONSTANT:
            values[spec.name] = spec.default_value
            defaulted.append(spec.name)
            provenance[spec.name] = FeatureProvenance(
                feature=spec.name, state=ValueState.DEFAULTED, capability=capability,
                source_fields=fields, formula=f"training constant {spec.default_value!r}",
                note="constant in the training split (scaler variance 0); exact for this model",
            )
            continue

        values[spec.name] = None
        missing.append(spec.name)
        reason_text = unavailable_reason(spec.name) if unavailable_reason else None
        provenance[spec.name] = FeatureProvenance(
            feature=spec.name, state=ValueState.MISSING, capability=capability,
            source_fields=fields, formula=formula,
            note=reason_text if capability is ProvenanceClass.UNAVAILABLE else (note or "source value was absent or undefined"),
        )

    usable = schema.n_features - len(missing) - len(invalid)
    coverage = usable / schema.n_features if schema.n_features else 0.0
    required_failures = [
        name for name in schema.required_features if name in invalid or name in missing
    ]

    if unsupported_reason is not None:
        status = MappingStatus.UNSUPPORTED
        reason = unsupported_reason
    elif required_failures:
        status = MappingStatus.UNSUPPORTED
        shown = ", ".join(required_failures[:8]) + (" ..." if len(required_failures) > 8 else "")
        reason = f"{len(required_failures)} required feature(s) unavailable or invalid: {shown}"
    elif coverage + 1e-12 < min_cov:
        status = MappingStatus.PARTIAL
        reason = f"coverage {coverage:.2f} is below the minimum {min_cov:.2f} ({len(missing)} missing, {len(invalid)} invalid)"
    else:
        status = MappingStatus.MAPPED
        reason = None
        if invalid:
            reason = f"{len(invalid)} non-required feature(s) invalid"

    return MappingReport(
        schema_id=schema.schema_id,
        schema_version=schema.version,
        source=source,
        source_record_id=source_record_id,
        adapter=adapter,
        status=status,
        reason=reason,
        values=values,
        provenance=provenance,
        coverage=coverage,
        min_coverage=min_cov,
        missing_features=missing,
        defaulted_features=defaulted,
        approximated_features=approximated,
        invalid_features=invalid,
        required_failures=required_failures,
    )


def _apply_table(
    spec: SourceAdapterSpec,
    subject: Any,
    *,
    policy: MappingPolicy | None,
    source_record_id: str | None,
    unsupported_reason: str | None = None,
) -> MappingReport:
    schema = _schema(spec.schema_id)
    raw: dict[str, Any] = {}
    hints: dict[str, tuple[ProvenanceClass, tuple[str, ...], str | None, str | None]] = {}
    for name, derivation in spec.derivations.items():
        hints[name] = (derivation.capability, derivation.inputs, derivation.formula, derivation.limitation or None)
        try:
            raw[name] = derivation.compute(subject)
        except (AttributeError, KeyError, TypeError, ValueError, ZeroDivisionError):
            raw[name] = None
    return build_report(
        schema=schema,
        source=spec.source,
        adapter=spec.adapter,
        raw_values=raw,
        provenance_hint=hints,
        policy=policy,
        source_record_id=source_record_id,
        unsupported_reason=unsupported_reason,
        unavailable_reason=spec.reason_unavailable,
    )


# --------------------------------------------------------------------------- #
# Public adapters                                                              #
# --------------------------------------------------------------------------- #


def _canonical_record(record: Mapping[str, Any]) -> dict[str, Any]:
    return {canonical_feature_name(str(k)): v for k, v in record.items()}


def map_nslkdd_record(
    record: Mapping[str, Any],
    *,
    source: SourceType = SourceType.DATASET_REPLAY,
    policy: MappingPolicy | None = None,
    record_id: str | None = None,
) -> MappingReport:
    """Map an NSL-KDD connection record (dataset replay or precomputed dict)."""
    spec = ADAPTERS[(source, "nslkdd_41")]
    return _apply_table(spec, _canonical_record(record), policy=policy, source_record_id=record_id)


def map_cicids_record(
    record: Mapping[str, Any],
    *,
    source: SourceType = SourceType.DATASET_REPLAY,
    policy: MappingPolicy | None = None,
    record_id: str | None = None,
) -> MappingReport:
    """Map a CICIDS2017 flow record; header spellings with leading spaces are accepted."""
    spec = ADAPTERS[(source, "cicids2017_78")]
    return _apply_table(spec, _canonical_record(record), policy=policy, source_record_id=record_id)


def map_flow_to_cicids(flow: Any, *, policy: MappingPolicy | None = None) -> MappingReport:
    """Map a FlowAssembler ``NetworkFlow`` onto the CICIDS2017 schema."""
    spec = ADAPTERS[(SourceType.TSHARK_FLOW, "cicids2017_78")]
    return _apply_table(spec, flow, policy=policy, source_record_id=str(getattr(flow, "id", "")) or None)


def map_flow_to_nslkdd(
    flow: Any,
    history: FlowHistory | Sequence[Any] | None = None,
    *,
    policy: MappingPolicy | None = None,
) -> MappingReport:
    """Map a ``NetworkFlow`` onto the NSL-KDD schema.

    Without ``history`` the 19 window features are unavailable, which makes the
    mapping ``unsupported`` (they are required).  With a history, the mapping
    is at best ``partial``: the 13 content features cannot come from flows.
    """
    window: dict[str, float] | None = None
    if history is not None:
        if isinstance(history, FlowHistory):
            prior = history.snapshot()
        else:
            prior = [_summarise(f) for f in history]
        current = _summarise(flow)
        if current.service is not None and current.flag is not None:
            window = _window_features(current, prior)
    spec = ADAPTERS[(SourceType.TSHARK_FLOW, "nslkdd_41")]
    return _apply_table(spec, _FlowCtx(flow=flow, window=window), policy=policy, source_record_id=str(getattr(flow, "id", "")) or None)


def detect_alert_source(alert: Any) -> SourceType:
    """Classify which telemetry source produced an ``Alert``."""
    full = getattr(alert, "full_log", None) or {}
    source = str(getattr(alert, "source", "") or "").lower()
    if isinstance(full, dict):
        if "nslkdd_record" in full or "cicids2017_record" in full or source == "dataset_replay":
            return SourceType.DATASET_REPLAY
        manager = full.get("manager") or {}
        if isinstance(manager, dict) and manager.get("name") == "heimdall-sim-manager":
            return SourceType.ENTERPRISE_GENERATOR
    if source in ("journalctl", "osquery"):
        return SourceType(source)
    if source in ("wazuh", ""):
        return SourceType.WAZUH_ALERT
    return SourceType.UNKNOWN


def _embedded_flow(alert: Any) -> Any | None:
    flow = getattr(alert, "network_flow", None)
    if flow is not None:
        return flow
    full = getattr(alert, "full_log", None)
    if isinstance(full, dict) and isinstance(full.get("network_flow"), dict):
        from src.models.network_flow import NetworkFlow

        try:
            return NetworkFlow.model_validate(full["network_flow"])
        except Exception:
            return None
    return None


def map_alert_to_nslkdd(
    alert: Any,
    *,
    history: FlowHistory | Sequence[Any] | None = None,
    policy: MappingPolicy | None = None,
) -> MappingReport:
    """Map an ``Alert`` onto the NSL-KDD schema.

    * An alert carrying an embedded NSL-KDD record (``full_log.nslkdd_record``,
      the dataset-replay contract) maps natively.
    * An alert carrying an embedded ``NetworkFlow`` is mapped as tshark telemetry.
    * Any other SIEM alert is ``unsupported``: it is not a connection record.
    """
    full = getattr(alert, "full_log", None)
    record_id = str(getattr(alert, "id", "")) or None
    if isinstance(full, dict) and isinstance(full.get("nslkdd_record"), dict):
        return map_nslkdd_record(full["nslkdd_record"], policy=policy, record_id=record_id)
    flow = _embedded_flow(alert)
    if flow is not None:
        return map_flow_to_nslkdd(flow, history, policy=policy)

    source = detect_alert_source(alert)
    key_source = source if (source, "nslkdd_41") in ADAPTERS and source is not SourceType.DATASET_REPLAY else SourceType.WAZUH_ALERT
    spec = ADAPTERS[(key_source, "nslkdd_41")]
    report = _apply_table(
        spec, alert, policy=policy, source_record_id=record_id,
        unsupported_reason=(
            f"{source.value} alerts are not NSL-KDD connection records; the LSTM needs "
            "connection-level telemetry (dataset replay, or tshark flows with a flow history)"
        ),
    )
    if source is SourceType.UNKNOWN:
        report.source = SourceType.UNKNOWN
    return report


def map_alert_to_cicids(alert: Any, *, policy: MappingPolicy | None = None) -> MappingReport:
    """Map an ``Alert`` onto the CICIDS2017 schema (embedded record/flow or unsupported)."""
    full = getattr(alert, "full_log", None)
    record_id = str(getattr(alert, "id", "")) or None
    if isinstance(full, dict) and isinstance(full.get("cicids2017_record"), dict):
        return map_cicids_record(full["cicids2017_record"], policy=policy, record_id=record_id)
    flow = _embedded_flow(alert)
    if flow is not None:
        return map_flow_to_cicids(flow, policy=policy)

    source = detect_alert_source(alert)
    key_source = source if (source, "cicids2017_78") in ADAPTERS and source is not SourceType.DATASET_REPLAY else SourceType.WAZUH_ALERT
    spec = ADAPTERS[(key_source, "cicids2017_78")]
    report = _apply_table(
        spec, alert, policy=policy, source_record_id=record_id,
        unsupported_reason=(
            f"{source.value} alerts carry no packet-level flow statistics; the CNN needs "
            "CICFlowMeter-style flows (dataset replay or tshark NetworkFlow)"
        ),
    )
    if source is SourceType.UNKNOWN:
        report.source = SourceType.UNKNOWN
    return report


def map_log_event(event: Any, schema_id: str, *, policy: MappingPolicy | None = None) -> MappingReport:
    """Map a collector ``LogEvent`` (journalctl / osquery / replay)."""
    source_value = getattr(getattr(event, "source", None), "value", getattr(event, "source", "")) or ""
    record_id = str(getattr(event, "id", "")) or None
    raw = getattr(event, "raw", None) or {}
    if source_value == "replay":
        if schema_id == "nslkdd_41" and isinstance(raw.get("nslkdd_record"), dict):
            return map_nslkdd_record(raw["nslkdd_record"], policy=policy, record_id=record_id)
        if schema_id == "cicids2017_78" and isinstance(raw.get("cicids2017_record"), dict):
            return map_cicids_record(raw["cicids2017_record"], policy=policy, record_id=record_id)
        source = SourceType.UNKNOWN
        spec = ADAPTERS[(SourceType.JOURNALCTL, schema_id)]
    else:
        try:
            source = SourceType(source_value)
        except ValueError:
            source = SourceType.UNKNOWN
        spec = ADAPTERS.get((source, schema_id), ADAPTERS[(SourceType.JOURNALCTL, schema_id)])
    report = _apply_table(
        spec, event, policy=policy, source_record_id=record_id,
        unsupported_reason=f"{source.value} log events cannot be mapped to {schema_id} records",
    )
    report.source = source
    return report


# --------------------------------------------------------------------------- #
# Report -> model input                                                        #
# --------------------------------------------------------------------------- #


def require_inference_permitted(report: MappingReport, policy: MappingPolicy | None = None) -> None:
    """Raise :class:`InsufficientFeatureMapping` unless the policy permits inference."""
    if not (policy or MappingPolicy()).permits(report):
        raise InsufficientFeatureMapping(report)


def raw_vector(
    report: MappingReport,
    columns: Sequence[str],
    impute: Mapping[str, float],
    *,
    policy: MappingPolicy | None = None,
) -> list[float | str]:
    """Order a permitted report's values by ``columns``.

    Missing/invalid values are imputed from ``impute`` (training means) only
    when the policy permits partial inference; every imputation is recorded in
    ``report.imputed_features``.
    """
    require_inference_permitted(report, policy)
    out: list[float | str] = []
    imputed: list[str] = []
    for column in columns:
        name = canonical_feature_name(column)
        value = report.values.get(name)
        if value is None:
            if name not in impute:
                raise InsufficientFeatureMapping(report)
            value = impute[name]
            imputed.append(name)
        out.append(value)
    report.imputed_features = imputed
    return out


_STATUS_ORDER = {MappingStatus.MAPPED: 0, MappingStatus.PARTIAL: 1, MappingStatus.UNSUPPORTED: 2}


def aggregate_reports(reports: Sequence[MappingReport]) -> dict[str, Any]:
    """Summarise the provenance of a window of mapped records (LSTM input).

    The window is only as good as its worst record: status is the worst
    status, coverage the minimum coverage, and defaulted/imputed features the
    union across records.
    """
    if not reports:
        return {}
    worst = max(reports, key=lambda r: _STATUS_ORDER[r.status])
    sources = sorted({r.source.value for r in reports})
    defaulted = sorted({f for r in reports for f in r.defaulted_features})
    imputed = sorted({f for r in reports for f in r.imputed_features})
    reasons = [r.reason for r in reports if r.reason]
    return {
        "source": sources[0] if len(sources) == 1 else "+".join(sources),
        "adapter_version": worst.adapter_version,
        "mapping_status": worst.status.value,
        "coverage": min(r.coverage for r in reports),
        "defaulted_features": defaulted + [f"imputed:{f}" for f in imputed],
        "reason": reasons[0] if reasons else None,
    }
