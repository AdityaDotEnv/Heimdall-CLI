"""Tests for src.detection.feature_extraction."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.detection.feature_extraction import (
    CATEGORICAL_DEFAULTS,
    CATEGORICAL_FEATURES,
    NSL_KDD_FEATURE_NAMES,
    NUMERIC_FEATURES,
    N_FEATURES,
    alert_to_features,
    nslkdd_to_features,
)


# --------------------------------------------------------------------------- #
# helpers                                                                      #
# --------------------------------------------------------------------------- #

def _make_nslkdd_row(**overrides: object) -> dict:
    """Minimal NSL-KDD row with sensible defaults."""
    row: dict = {
        "duration": 0,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
        "src_bytes": 200,
        "dst_bytes": 400,
        "land": 0,
        "wrong_fragment": 0,
        "urgent": 0,
        "hot": 0,
        "num_failed_logins": 0,
        "logged_in": 1,
        "num_compromised": 0,
        "root_shell": 0,
        "su_attempted": 0,
        "num_root": 0,
        "num_file_creations": 0,
        "num_shells": 0,
        "num_access_files": 0,
        "num_outbound_cmds": 0,
        "is_host_login": 0,
        "is_guest_login": 0,
        "count": 5,
        "srv_count": 5,
        "serror_rate": 0.0,
        "srv_serror_rate": 0.0,
        "rerror_rate": 0.0,
        "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0,
        "srv_diff_host_rate": 0.0,
        "dst_host_count": 255,
        "dst_host_srv_count": 255,
        "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0,
        "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0,
        "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0,
        "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0,
    }
    row.update(overrides)
    return row


class _FakeAlert:
    """Lightweight Alert stand-in — avoids importing pydantic for unit tests."""

    def __init__(self, **kwargs: object) -> None:
        for k, v in kwargs.items():
            setattr(self, k, v)


class _FakeSeverity:
    """Stand-in for src.models.Severity enum."""

    def __init__(self, value: str) -> None:
        self.value = value

# --------------------------------------------------------------------------- #
# Schema constant verification                                                 #
# --------------------------------------------------------------------------- #

class TestSchemaConstants:
    """Explicit guard tests that enforce the corrected 41-feature NSL-KDD schema."""

    def test_total_feature_count_is_41(self) -> None:
        assert N_FEATURES == 41, (
            f"Expected 41 features, got {N_FEATURES}. "
            "Check NSL_KDD_FEATURE_NAMES in feature_extraction.py"
        )
        assert len(NSL_KDD_FEATURE_NAMES) == 41

    def test_categorical_count_is_3(self) -> None:
        assert len(CATEGORICAL_FEATURES) == 3
        assert set(CATEGORICAL_FEATURES) == {"protocol_type", "service", "flag"}

    def test_numeric_count_is_38(self) -> None:
        assert len(NUMERIC_FEATURES) == 38

    def test_srv_serror_rate_present(self) -> None:
        assert "srv_serror_rate" in NSL_KDD_FEATURE_NAMES

    def test_srv_rerror_rate_present(self) -> None:
        assert "srv_rerror_rate" in NSL_KDD_FEATURE_NAMES

    def test_label_not_a_feature(self) -> None:
        assert "label" not in NSL_KDD_FEATURE_NAMES

    def test_difficulty_level_not_a_feature(self) -> None:
        assert "difficulty_level" not in NSL_KDD_FEATURE_NAMES

    def test_feature_ordering_matches_colab(self) -> None:
        """Exact positional check against the Colab Cell 4 schema."""
        expected = [
            "duration", "protocol_type", "service", "flag",
            "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent",
            "hot", "num_failed_logins", "logged_in", "num_compromised",
            "root_shell", "su_attempted", "num_root", "num_file_creations",
            "num_shells", "num_access_files", "num_outbound_cmds",
            "is_host_login", "is_guest_login",
            "count", "srv_count",
            "serror_rate", "srv_serror_rate",
            "rerror_rate", "srv_rerror_rate",
            "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
            "dst_host_count", "dst_host_srv_count",
            "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
            "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
            "dst_host_serror_rate", "dst_host_srv_serror_rate",
            "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
        ]
        assert NSL_KDD_FEATURE_NAMES == expected, (
            "Feature order mismatch with Colab Cell 4 schema. "
            "First divergence at index "
            + str(next(
                i for i, (a, b) in enumerate(zip(NSL_KDD_FEATURE_NAMES, expected))
                if a != b
            ) if NSL_KDD_FEATURE_NAMES != expected else "N/A")
        )

    def test_srv_serror_rate_position(self) -> None:
        """Must be at index 25 (0-based), i.e. feature 26 in 1-based Colab schema."""
        assert NSL_KDD_FEATURE_NAMES.index("srv_serror_rate") == 25

    def test_srv_rerror_rate_position(self) -> None:
        """Must be at index 27 (0-based), i.e. feature 28 in 1-based Colab schema."""
        assert NSL_KDD_FEATURE_NAMES.index("srv_rerror_rate") == 27




class TestNslkddToFeatures:
    def test_returns_41_keys(self) -> None:
        row = _make_nslkdd_row()
        feats = nslkdd_to_features(row)
        assert len(feats) == N_FEATURES
        assert set(feats.keys()) == set(NSL_KDD_FEATURE_NAMES)

    def test_preserves_categorical_values(self) -> None:
        row = _make_nslkdd_row(protocol_type="udp", service="ftp", flag="REJ")
        feats = nslkdd_to_features(row)
        assert feats["protocol_type"] == "udp"
        assert feats["service"] == "ftp"
        assert feats["flag"] == "REJ"

    def test_preserves_numeric_values(self) -> None:
        row = _make_nslkdd_row(duration=120, src_bytes=500)
        feats = nslkdd_to_features(row)
        assert feats["duration"] == 120.0
        assert feats["src_bytes"] == 500.0

    def test_missing_keys_get_defaults(self) -> None:
        feats = nslkdd_to_features({})
        assert feats["protocol_type"] == CATEGORICAL_DEFAULTS["protocol_type"]
        assert feats["duration"] == 0.0

    def test_non_numeric_value_defaults_to_zero(self) -> None:
        row = _make_nslkdd_row(duration="bad_value")
        feats = nslkdd_to_features(row)
        assert feats["duration"] == 0.0

    def test_question_mark_handled(self) -> None:
        """NSL-KDD uses '?' for missing values."""
        row = _make_nslkdd_row(num_outbound_cmds="?")
        feats = nslkdd_to_features(row)
        assert feats["num_outbound_cmds"] == 0.0


# --------------------------------------------------------------------------- #
# alert_to_features                                                            #
# --------------------------------------------------------------------------- #

class TestAlertToFeatures:
    def test_returns_41_keys(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("high"))
        feats = alert_to_features(alert)
        assert len(feats) == N_FEATURES
        assert set(feats.keys()) == set(NSL_KDD_FEATURE_NAMES)

    def test_severity_raw_mapped_to_hot(self) -> None:
        alert = _FakeAlert(id="a1", severity_raw=10, severity=_FakeSeverity("high"))
        feats = alert_to_features(alert)
        assert feats["hot"] == 10.0

    def test_severity_enum_mapped_when_no_raw(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("critical"))
        feats = alert_to_features(alert)
        assert feats["hot"] == 4.0  # critical → 4

    def test_source_ip_sets_count(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("low"), source_ip="10.0.0.1")
        feats = alert_to_features(alert)
        assert feats["count"] == 1.0

    def test_dest_ip_sets_dst_host_count(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("low"), dest_ip="10.0.0.2")
        feats = alert_to_features(alert)
        assert feats["dst_host_count"] == 1.0

    def test_decoder_udp_sets_protocol(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("info"), decoder="udp-syslog")
        feats = alert_to_features(alert)
        assert feats["protocol_type"] == "udp"

    def test_no_decoder_defaults_tcp(self) -> None:
        alert = _FakeAlert(id="a1", severity=_FakeSeverity("info"))
        feats = alert_to_features(alert)
        assert feats["protocol_type"] == "tcp"

    def test_minimal_alert_does_not_crash(self) -> None:
        """An alert with almost no attributes should still produce 41 features."""
        alert = _FakeAlert(id="a1")
        feats = alert_to_features(alert)
        assert len(feats) == N_FEATURES

    def test_categorical_defaults_are_valid(self) -> None:
        alert = _FakeAlert(id="a1")
        feats = alert_to_features(alert)
        for col in CATEGORICAL_FEATURES:
            assert feats[col] == CATEGORICAL_DEFAULTS[col]
