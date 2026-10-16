"""Authoritative feature schemas for the CNN and LSTM detectors.

This module is the single source of truth for *what each detector expects*:
feature names, their order, data types, units, valid ranges, categorical
vocabularies, nullability, whether a feature is required before inference
may run, how it is preprocessed and what provenance a value must carry.

Everything else derives from here:

* ``feature_extraction.NSL_KDD_FEATURE_NAMES`` is read from
  :data:`NSLKDD_SCHEMA` rather than maintained as a second list.
* ``src/detection/mapping.py`` validates every adapter output against these
  specs before a value may reach a model.
* ``tests/detection/test_feature_registry.py`` asserts that the trained
  artefacts (``models/lstm/feature_config.json``, the LSTM scaler's
  ``feature_names_in_`` and the CNN checkpoint's ``feature_columns``) agree
  with the registry, so a retrained model with a different column order
  fails loudly instead of silently mis-ordering inputs.

Default values
--------------
A spec may declare ``default_policy="training_constant"``.  That is used only
for features that are *constant in the training data* (verified against the
fitted scaler: variance 0 / scale 1 and mean 0).  Supplying that constant is
semantically justified -- the model never saw any other value -- and is still
recorded as a *defaulted* feature in every mapping report.  No other feature
has a default: an unobservable feature is reported missing, never zero-filled.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

REGISTRY_VERSION = "1.0.0"


class FeatureType(str, Enum):
    """Data type of a raw (pre-encoding, pre-scaling) feature value."""

    CONTINUOUS = "continuous"  # real-valued, e.g. seconds, bytes/s
    COUNT = "count"  # non-negative integer
    BINARY = "binary"  # 0 or 1
    RATE = "rate"  # fraction in [0, 1]
    CATEGORICAL = "categorical"  # string drawn from a fixed vocabulary


class DefaultPolicy(str, Enum):
    """When, if ever, a value may be supplied that the source did not observe."""

    NONE = "none"  # never default; a missing value is missing
    TRAINING_CONSTANT = "training_constant"  # constant in training data; constant is exact


@dataclass(frozen=True)
class FeatureSpec:
    """Contract for one detector input feature."""

    name: str
    index: int
    dtype: FeatureType
    unit: str | None = None
    min_value: float | None = None
    max_value: float | None = None
    categories: tuple[str, ...] = ()
    nullable: bool = False
    required_for_inference: bool = False
    preprocessing: str = "standard_scale"
    provenance: str = ""
    group: str = ""
    default_policy: DefaultPolicy = DefaultPolicy.NONE
    default_value: float | str | None = None
    description: str = ""

    def validate(self, value: Any) -> tuple[bool, Any, str]:
        """Check one raw value against this spec.

        Returns ``(ok, normalised_value, problem)``.  ``problem`` is empty
        when ``ok`` is True.  The value is never silently replaced: a value
        that fails validation is reported, not coerced to a default.
        """
        if value is None:
            return False, None, "value is null"

        if self.dtype is FeatureType.CATEGORICAL:
            if not isinstance(value, str):
                return False, value, f"expected a category string, got {type(value).__name__}"
            if self.categories and value not in self.categories:
                return False, value, f"unknown category {value!r}"
            return True, value, ""

        if isinstance(value, bool):
            numeric = float(value)
        elif isinstance(value, (int, float)):
            numeric = float(value)
        elif isinstance(value, str):
            try:
                numeric = float(value.strip())
            except ValueError:
                return False, value, f"non-numeric value {value!r}"
        else:
            return False, value, f"expected a number, got {type(value).__name__}"

        if math.isnan(numeric):
            return False, numeric, "value is NaN"
        if math.isinf(numeric):
            return False, numeric, "value is infinite"

        if self.dtype is FeatureType.BINARY and numeric not in (0.0, 1.0):
            return False, numeric, f"binary feature must be 0 or 1, got {numeric}"
        if self.dtype is FeatureType.COUNT and not float(numeric).is_integer():
            return False, numeric, f"count feature must be an integer, got {numeric}"
        if self.min_value is not None and numeric < self.min_value:
            return False, numeric, f"{numeric} is below the valid minimum {self.min_value}"
        if self.max_value is not None and numeric > self.max_value:
            return False, numeric, f"{numeric} is above the valid maximum {self.max_value}"
        return True, numeric, ""


@dataclass(frozen=True)
class DetectorSchema:
    """The full, ordered input contract of one detector."""

    schema_id: str
    version: str
    model_family: str
    dataset: str
    features: tuple[FeatureSpec, ...]
    record_semantics: str
    default_min_coverage: float = 0.9
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def feature_names(self) -> list[str]:
        return [spec.name for spec in self.features]

    @property
    def n_features(self) -> int:
        return len(self.features)

    @property
    def categorical_features(self) -> list[str]:
        return [s.name for s in self.features if s.dtype is FeatureType.CATEGORICAL]

    @property
    def numeric_features(self) -> list[str]:
        return [s.name for s in self.features if s.dtype is not FeatureType.CATEGORICAL]

    @property
    def required_features(self) -> list[str]:
        return [s.name for s in self.features if s.required_for_inference]

    def spec(self, name: str) -> FeatureSpec:
        canonical = canonical_feature_name(name)
        for spec in self.features:
            if spec.name == canonical:
                return spec
        raise KeyError(f"{self.schema_id} has no feature {name!r}")

    def has(self, name: str) -> bool:
        canonical = canonical_feature_name(name)
        return any(spec.name == canonical for spec in self.features)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_id": self.schema_id,
            "version": self.version,
            "model_family": self.model_family,
            "dataset": self.dataset,
            "record_semantics": self.record_semantics,
            "default_min_coverage": self.default_min_coverage,
            "n_features": self.n_features,
            "features": [
                {
                    "index": s.index,
                    "name": s.name,
                    "dtype": s.dtype.value,
                    "unit": s.unit,
                    "min": s.min_value,
                    "max": s.max_value,
                    "categories": list(s.categories),
                    "nullable": s.nullable,
                    "required_for_inference": s.required_for_inference,
                    "preprocessing": s.preprocessing,
                    "provenance": s.provenance,
                    "group": s.group,
                    "default_policy": s.default_policy.value,
                    "default_value": s.default_value,
                }
                for s in self.features
            ],
        }


def canonical_feature_name(name: str) -> str:
    """Canonical feature name: CICIDS2017 CSV headers carry stray leading
    spaces (``" Destination Port"``); the trained checkpoint does not.  All
    lookups go through this so the two spellings can never silently miss."""
    return name.strip()


# --------------------------------------------------------------------------- #
# NSL-KDD (41 features) -- LSTM                                                #
# --------------------------------------------------------------------------- #

# Vocabularies are the classes of the fitted LabelEncoders shipped in
# models/lstm/label_encoders.pkl (verified by tests).
_PROTOCOLS = ("icmp", "tcp", "udp")
_SERVICES = (
    "IRC", "X11", "Z39_50", "aol", "auth", "bgp", "courier", "csnet_ns", "ctf",
    "daytime", "discard", "domain", "domain_u", "echo", "eco_i", "ecr_i", "efs",
    "exec", "finger", "ftp", "ftp_data", "gopher", "hostnames", "http", "http_443",
    "http_8001", "imap4", "iso_tsap", "klogin", "kshell", "ldap", "link", "login",
    "mtp", "name", "netbios_dgm", "netbios_ns", "netbios_ssn", "netstat", "nnsp",
    "nntp", "ntp_u", "other", "pm_dump", "pop_2", "pop_3", "printer", "private",
    "red_i", "remote_job", "rje", "shell", "smtp", "sql_net", "ssh", "sunrpc",
    "supdup", "systat", "telnet", "tftp_u", "tim_i", "time", "urh_i", "urp_i",
    "uucp", "uucp_path", "vmnet", "whois",
)
_FLAGS = ("OTH", "REJ", "RSTO", "RSTOS0", "RSTR", "S0", "S1", "S2", "S3", "SF", "SH")

_CONN = "one NSL-KDD connection record (Bro/Zeek-style TCP/UDP/ICMP connection summary)"
_PAYLOAD = "payload/content inspection of the connection (host audit or DPI)"
_WIN2S = "the preceding 2-second window of connection records"
_WIN100 = "the preceding 100 connection records to the same destination host"

# (name, dtype, unit, min, max, required, group, provenance, description)
_NSLKDD_ROWS: list[tuple[Any, ...]] = [
    ("duration", FeatureType.CONTINUOUS, "seconds", 0, None, True, "basic", _CONN, "connection length"),
    ("protocol_type", FeatureType.CATEGORICAL, None, None, None, True, "basic", _CONN, "transport protocol"),
    ("service", FeatureType.CATEGORICAL, None, None, None, True, "basic", _CONN, "destination network service"),
    ("flag", FeatureType.CATEGORICAL, None, None, None, True, "basic", _CONN, "connection status (Bro conn_state)"),
    ("src_bytes", FeatureType.COUNT, "bytes", 0, None, True, "basic", _CONN, "payload bytes source -> destination"),
    ("dst_bytes", FeatureType.COUNT, "bytes", 0, None, True, "basic", _CONN, "payload bytes destination -> source"),
    ("land", FeatureType.BINARY, None, 0, 1, False, "basic", _CONN, "1 if src/dst host and port are equal"),
    ("wrong_fragment", FeatureType.COUNT, "fragments", 0, None, False, "basic", _CONN, "number of wrong fragments"),
    ("urgent", FeatureType.COUNT, "packets", 0, None, False, "basic", _CONN, "number of urgent packets"),
    ("hot", FeatureType.COUNT, "indicators", 0, None, False, "content", _PAYLOAD, "number of 'hot' content indicators"),
    ("num_failed_logins", FeatureType.COUNT, "attempts", 0, None, False, "content", _PAYLOAD, "failed login attempts in the connection"),
    ("logged_in", FeatureType.BINARY, None, 0, 1, False, "content", _PAYLOAD, "1 if successfully logged in"),
    ("num_compromised", FeatureType.COUNT, "conditions", 0, None, False, "content", _PAYLOAD, "number of compromised conditions"),
    ("root_shell", FeatureType.BINARY, None, 0, 1, False, "content", _PAYLOAD, "1 if a root shell was obtained"),
    ("su_attempted", FeatureType.COUNT, None, 0, 2, False, "content", _PAYLOAD, "'su root' attempted (dataset uses 0-2)"),
    ("num_root", FeatureType.COUNT, "accesses", 0, None, False, "content", _PAYLOAD, "number of root accesses"),
    ("num_file_creations", FeatureType.COUNT, "operations", 0, None, False, "content", _PAYLOAD, "file creation operations"),
    ("num_shells", FeatureType.COUNT, "prompts", 0, None, False, "content", _PAYLOAD, "number of shell prompts"),
    ("num_access_files", FeatureType.COUNT, "operations", 0, None, False, "content", _PAYLOAD, "operations on access-control files"),
    ("num_outbound_cmds", FeatureType.COUNT, "commands", 0, None, False, "content", _PAYLOAD, "outbound commands in an ftp session"),
    ("is_host_login", FeatureType.BINARY, None, 0, 1, False, "content", _PAYLOAD, "1 if the login is on the 'hot' host list"),
    ("is_guest_login", FeatureType.BINARY, None, 0, 1, False, "content", _PAYLOAD, "1 if the login is a guest login"),
    ("count", FeatureType.COUNT, "connections", 0, 511, True, "traffic", _WIN2S, "connections to the same host in the past 2 s"),
    ("srv_count", FeatureType.COUNT, "connections", 0, 511, True, "traffic", _WIN2S, "connections to the same service in the past 2 s"),
    ("serror_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-host connections with SYN errors"),
    ("srv_serror_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-service connections with SYN errors"),
    ("rerror_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-host connections with REJ errors"),
    ("srv_rerror_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-service connections with REJ errors"),
    ("same_srv_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-host connections to the same service"),
    ("diff_srv_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-host connections to different services"),
    ("srv_diff_host_rate", FeatureType.RATE, "fraction", 0, 1, True, "traffic", _WIN2S, "fraction of same-service connections to different hosts"),
    ("dst_host_count", FeatureType.COUNT, "connections", 0, 255, True, "host", _WIN100, "connections to the same destination host"),
    ("dst_host_srv_count", FeatureType.COUNT, "connections", 0, 255, True, "host", _WIN100, "connections to the same host and service"),
    ("dst_host_same_srv_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "same-service fraction of dst_host_count"),
    ("dst_host_diff_srv_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "different-service fraction of dst_host_count"),
    ("dst_host_same_src_port_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "same-source-port fraction of dst_host_srv_count"),
    ("dst_host_srv_diff_host_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "different-host fraction of dst_host_srv_count"),
    ("dst_host_serror_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "SYN-error fraction of dst_host_count"),
    ("dst_host_srv_serror_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "SYN-error fraction of dst_host_srv_count"),
    ("dst_host_rerror_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "REJ-error fraction of dst_host_count"),
    ("dst_host_srv_rerror_rate", FeatureType.RATE, "fraction", 0, 1, True, "host", _WIN100, "REJ-error fraction of dst_host_srv_count"),
]

# Constant in the NSL-KDD training split (scaler variance == 0, mean == 0).
_NSLKDD_TRAINING_CONSTANTS: dict[str, float] = {"num_outbound_cmds": 0.0}


def _build_nslkdd() -> DetectorSchema:
    specs = []
    for index, (name, dtype, unit, lo, hi, required, group, provenance, description) in enumerate(_NSLKDD_ROWS):
        categories: tuple[str, ...] = ()
        preprocessing = "standard_scale"
        if dtype is FeatureType.CATEGORICAL:
            categories = {"protocol_type": _PROTOCOLS, "service": _SERVICES, "flag": _FLAGS}[name]
            preprocessing = "label_encode(models/lstm/label_encoders.pkl) -> standard_scale"
        default_policy = DefaultPolicy.NONE
        default_value = None
        if name in _NSLKDD_TRAINING_CONSTANTS:
            default_policy = DefaultPolicy.TRAINING_CONSTANT
            default_value = _NSLKDD_TRAINING_CONSTANTS[name]
        specs.append(
            FeatureSpec(
                name=name,
                index=index,
                dtype=dtype,
                unit=unit,
                min_value=None if lo is None else float(lo),
                max_value=None if hi is None else float(hi),
                categories=categories,
                nullable=False,
                required_for_inference=required,
                preprocessing=preprocessing,
                provenance=provenance,
                group=group,
                default_policy=default_policy,
                default_value=default_value,
                description=description,
            )
        )
    return DetectorSchema(
        schema_id="nslkdd_41",
        version="1.0.0",
        model_family="lstm_nslkdd",
        dataset="NSL-KDD",
        features=tuple(specs),
        record_semantics=(
            "Each row is one network connection summarised by the KDD'99 feature "
            "extractor. 'traffic' features need a 2-second window of prior "
            "connections and 'host' features the prior 100 connections to the "
            "same destination host. 'content' features need payload inspection. "
            "The LSTM consumes a window of 20 consecutive records."
        ),
        default_min_coverage=0.9,
        notes=(
            "SIEM alerts are not connection records; see docs/input_schemas.md.",
        ),
    )


# --------------------------------------------------------------------------- #
# CICIDS2017 (78 features) -- CNN                                              #
# --------------------------------------------------------------------------- #

_FLOW = "one CICFlowMeter bidirectional flow record"
_US = "microseconds"

# Order is the CNN checkpoint's feature_columns order (verified by tests).
# (name, dtype, unit, min, max, required)
_CICIDS_ROWS: list[tuple[Any, ...]] = [
    ("Destination Port", FeatureType.COUNT, "port", 0, 65535, True),
    ("Flow Duration", FeatureType.CONTINUOUS, _US, 0, None, True),
    ("Total Fwd Packets", FeatureType.COUNT, "packets", 0, None, True),
    ("Total Backward Packets", FeatureType.COUNT, "packets", 0, None, True),
    ("Total Length of Fwd Packets", FeatureType.CONTINUOUS, "bytes", 0, None, True),
    ("Total Length of Bwd Packets", FeatureType.CONTINUOUS, "bytes", 0, None, True),
    ("Fwd Packet Length Max", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Fwd Packet Length Min", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Fwd Packet Length Mean", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Fwd Packet Length Std", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Bwd Packet Length Max", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Bwd Packet Length Min", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Bwd Packet Length Mean", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Bwd Packet Length Std", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Flow Bytes/s", FeatureType.CONTINUOUS, "bytes/second", 0, None, False),
    ("Flow Packets/s", FeatureType.CONTINUOUS, "packets/second", 0, None, False),
    ("Flow IAT Mean", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Flow IAT Std", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Flow IAT Max", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Flow IAT Min", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd IAT Total", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd IAT Mean", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd IAT Std", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd IAT Max", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd IAT Min", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Bwd IAT Total", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Bwd IAT Mean", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Bwd IAT Std", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Bwd IAT Max", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Bwd IAT Min", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Fwd PSH Flags", FeatureType.COUNT, "packets", 0, None, False),
    ("Bwd PSH Flags", FeatureType.COUNT, "packets", 0, None, False),
    ("Fwd URG Flags", FeatureType.COUNT, "packets", 0, None, False),
    ("Bwd URG Flags", FeatureType.COUNT, "packets", 0, None, False),
    ("Fwd Header Length", FeatureType.CONTINUOUS, "bytes", None, None, False),
    ("Bwd Header Length", FeatureType.CONTINUOUS, "bytes", None, None, False),
    ("Fwd Packets/s", FeatureType.CONTINUOUS, "packets/second", 0, None, False),
    ("Bwd Packets/s", FeatureType.CONTINUOUS, "packets/second", 0, None, False),
    ("Min Packet Length", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Max Packet Length", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Packet Length Mean", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Packet Length Std", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Packet Length Variance", FeatureType.CONTINUOUS, "bytes^2", 0, None, False),
    ("FIN Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("SYN Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("RST Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("PSH Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("ACK Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("URG Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("CWE Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("ECE Flag Count", FeatureType.COUNT, "packets", 0, None, False),
    ("Down/Up Ratio", FeatureType.CONTINUOUS, "ratio", 0, None, False),
    ("Average Packet Size", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Avg Fwd Segment Size", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Avg Bwd Segment Size", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Fwd Header Length.1", FeatureType.CONTINUOUS, "bytes", None, None, False),
    ("Fwd Avg Bytes/Bulk", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Fwd Avg Packets/Bulk", FeatureType.CONTINUOUS, "packets", 0, None, False),
    ("Fwd Avg Bulk Rate", FeatureType.CONTINUOUS, "bytes/second", 0, None, False),
    ("Bwd Avg Bytes/Bulk", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Bwd Avg Packets/Bulk", FeatureType.CONTINUOUS, "packets", 0, None, False),
    ("Bwd Avg Bulk Rate", FeatureType.CONTINUOUS, "bytes/second", 0, None, False),
    ("Subflow Fwd Packets", FeatureType.COUNT, "packets", 0, None, False),
    ("Subflow Fwd Bytes", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Subflow Bwd Packets", FeatureType.COUNT, "packets", 0, None, False),
    ("Subflow Bwd Bytes", FeatureType.CONTINUOUS, "bytes", 0, None, False),
    ("Init_Win_bytes_forward", FeatureType.CONTINUOUS, "bytes", -1, 65535, False),
    ("Init_Win_bytes_backward", FeatureType.CONTINUOUS, "bytes", -1, 65535, False),
    ("act_data_pkt_fwd", FeatureType.COUNT, "packets", 0, None, False),
    ("min_seg_size_forward", FeatureType.CONTINUOUS, "bytes", None, None, False),
    ("Active Mean", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Active Std", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Active Max", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Active Min", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Idle Mean", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Idle Std", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Idle Max", FeatureType.CONTINUOUS, _US, 0, None, False),
    ("Idle Min", FeatureType.CONTINUOUS, _US, 0, None, False),
]

# Constant zero across the CICIDS2017 training split: the checkpoint's
# scaler_mean is 0 and scaler_scale is 1 (sklearn's zero-variance guard).
_CICIDS_TRAINING_CONSTANTS: dict[str, float] = {
    "Bwd PSH Flags": 0.0,
    "Bwd URG Flags": 0.0,
    "Fwd Avg Bytes/Bulk": 0.0,
    "Fwd Avg Packets/Bulk": 0.0,
    "Fwd Avg Bulk Rate": 0.0,
    "Bwd Avg Bytes/Bulk": 0.0,
    "Bwd Avg Packets/Bulk": 0.0,
    "Bwd Avg Bulk Rate": 0.0,
}


def _build_cicids() -> DetectorSchema:
    specs = []
    for index, (name, dtype, unit, lo, hi, required) in enumerate(_CICIDS_ROWS):
        default_policy = DefaultPolicy.NONE
        default_value = None
        if name in _CICIDS_TRAINING_CONSTANTS:
            default_policy = DefaultPolicy.TRAINING_CONSTANT
            default_value = _CICIDS_TRAINING_CONSTANTS[name]
        group = "flow_identity" if required else "flow_statistics"
        specs.append(
            FeatureSpec(
                name=name,
                index=index,
                dtype=dtype,
                unit=unit,
                min_value=None if lo is None else float(lo),
                max_value=None if hi is None else float(hi),
                nullable=False,
                required_for_inference=required,
                preprocessing="standard_scale(checkpoint scaler_mean/scaler_scale)",
                provenance=_FLOW,
                group=group,
                default_policy=default_policy,
                default_value=default_value,
            )
        )
    return DetectorSchema(
        schema_id="cicids2017_78",
        version="1.0.0",
        model_family="cnn_cicids2017",
        dataset="CICIDS2017",
        features=tuple(specs),
        record_semantics=(
            "Each row is one bidirectional flow produced by CICFlowMeter-V3 from "
            "full packet captures (payload lengths, per-packet header lengths, "
            "inter-arrival times, TCP flags and bulk-transfer statistics)."
        ),
        default_min_coverage=0.9,
        notes=(
            "Raw CSV headers carry leading spaces; canonical names are stripped.",
            "CICIDS2017 contains negative IAT/duration artefacts and infinite "
            "Flow Bytes/s values; such values are rejected at runtime.",
        ),
    )


NSLKDD_SCHEMA: DetectorSchema = _build_nslkdd()
CICIDS2017_SCHEMA: DetectorSchema = _build_cicids()

SCHEMAS: dict[str, DetectorSchema] = {
    NSLKDD_SCHEMA.schema_id: NSLKDD_SCHEMA,
    CICIDS2017_SCHEMA.schema_id: CICIDS2017_SCHEMA,
}


def get_schema(schema_id: str) -> DetectorSchema:
    """Look up a detector schema by id (``nslkdd_41`` or ``cicids2017_78``)."""
    try:
        return SCHEMAS[schema_id]
    except KeyError:
        raise KeyError(f"unknown detector schema {schema_id!r}; known: {sorted(SCHEMAS)}") from None


def check_feature_order(schema: DetectorSchema, names: Iterable[str]) -> list[str]:
    """Compare an artefact's feature order against the registry.

    Returns a list of human-readable problems; empty when the order matches.
    Names are compared in canonical (stripped) form.
    """
    observed = [canonical_feature_name(n) for n in names]
    expected = schema.feature_names
    problems: list[str] = []
    if len(observed) != len(expected):
        problems.append(f"expected {len(expected)} features, artefact has {len(observed)}")
    for position, (got, want) in enumerate(zip(observed, expected)):
        if got != want:
            problems.append(f"position {position}: artefact has {got!r}, registry expects {want!r}")
    return problems
