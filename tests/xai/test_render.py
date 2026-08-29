"""Tests for src.xai.render — the terminal explanation renderer.

Covers each acceptance criterion of the "Build explanation renderer for
terminal output" issue:

* feature importance rendered as an ASCII bar chart, width proportional to
  ``|attribution|``
* red for risk-increasing features, blue for risk-decreasing
* feature names truncated to 30 chars with an ellipsis
* ``color=False`` (the ``--no-color`` CLI flag) produces plain text with no
  ANSI escape codes, for piping to files
* a snapshot test comparing rendered output against a fixture file
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from src.models import FeatureAttribution, ModelFamily, ThreatClassification
from src.xai.render import (
    DECREASES_COLOR,
    INCREASES_COLOR,
    MAX_FEATURE_NAME_LEN,
    _attribution_lines,
    _bar,
    _truncate,
    print_explanation,
    render_attributions,
    render_explanation,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"

# --------------------------------------------------------------------------- #
# Shared fixtures                                                             #
# --------------------------------------------------------------------------- #


def _sample_attributions() -> list[FeatureAttribution]:
    return [
        FeatureAttribution(feature_name="dst_bytes", value=48239.0, attribution=0.842),
        FeatureAttribution(feature_name="count", value=17.0, attribution=0.623),
        FeatureAttribution(
            feature_name="same_srv_rate_over_a_very_long_window",
            value=0.12,
            attribution=-0.318,
        ),
        FeatureAttribution(feature_name="logged_in", value=0.0, attribution=-0.09),
        FeatureAttribution(feature_name="serror_rate", value=0.0, attribution=0.02),
    ]


def _sample_classification() -> ThreatClassification:
    return ThreatClassification(
        id="clf-001",
        alert_id="alert-42",
        model_family=ModelFamily.LSTM_NSLKDD,
        model_version="v1.0-test",
        predicted_class="dos",
        confidence=0.94,
        feature_attributions=_sample_attributions(),
        explanation=(
            "Alert triggered because dst bytes (increases risk), count "
            "(increases risk), same srv rate over a very long window "
            "(decreases risk)."
        ),
    )


# --------------------------------------------------------------------------- #
# AC: truncate long feature names to 30 chars with ellipsis                   #
# --------------------------------------------------------------------------- #


class TestTruncate:
    def test_short_name_unchanged(self):
        assert _truncate("dst_bytes") == "dst_bytes"

    def test_name_exactly_at_limit_unchanged(self):
        name = "a" * MAX_FEATURE_NAME_LEN
        assert _truncate(name) == name

    def test_long_name_truncated_to_30_with_ellipsis(self):
        name = "same_srv_rate_over_a_very_long_window"  # 37 chars
        result = _truncate(name)
        assert len(result) == MAX_FEATURE_NAME_LEN == 30
        assert result.endswith("...")
        assert result == "same_srv_rate_over_a_very_l..."

    def test_truncated_name_is_a_prefix_of_the_original(self):
        name = "an_extremely_long_synthetic_feature_name_for_testing"
        result = _truncate(name)
        assert name.startswith(result[:-3])


# --------------------------------------------------------------------------- #
# AC: bar width proportional to |attribution|                                 #
# --------------------------------------------------------------------------- #


class TestBar:
    def test_largest_attribution_gets_full_width(self):
        assert _bar(0.842, max_abs=0.842, width=30) == "#" * 30

    def test_half_magnitude_gets_half_width(self):
        assert _bar(0.5, max_abs=1.0, width=20) == "#" * 10

    def test_negative_attribution_uses_absolute_value(self):
        assert _bar(-0.5, max_abs=1.0, width=20) == "#" * 10

    def test_zero_attribution_gives_empty_bar(self):
        assert _bar(0.0, max_abs=1.0, width=20) == ""

    def test_zero_max_abs_gives_empty_bar_for_every_row(self):
        # Degenerate case: every attribution is 0 (e.g. all-zero window).
        assert _bar(0.0, max_abs=0.0, width=20) == ""

    def test_bar_never_exceeds_requested_width(self):
        assert len(_bar(999.0, max_abs=1.0, width=20)) == 20

    def test_proportional_across_a_full_attribution_set(self):
        attrs = _sample_attributions()
        max_abs = max(abs(fa.attribution) for fa in attrs)
        lengths = {fa.feature_name: len(_bar(fa.attribution, max_abs, 30)) for fa in attrs}
        # 0.842 is the largest magnitude -> full 30-char bar.
        assert lengths["dst_bytes"] == 30
        # Bars shrink monotonically with |attribution|.
        assert lengths["dst_bytes"] > lengths["count"] > lengths["same_srv_rate_over_a_very_long_window"]
        assert lengths["same_srv_rate_over_a_very_long_window"] > lengths["logged_in"] > lengths["serror_rate"]


# --------------------------------------------------------------------------- #
# AC: red for risk-increasing, blue for risk-decreasing                       #
# --------------------------------------------------------------------------- #


class TestColorCoding:
    def test_positive_attribution_uses_increases_color(self):
        attrs = [FeatureAttribution(feature_name="x", value=1.0, attribution=0.5)]
        text = _attribution_lines(attrs, bar_width=10)
        styles = {span.style for span in text.spans}
        assert INCREASES_COLOR in styles
        assert DECREASES_COLOR not in styles

    def test_negative_attribution_uses_decreases_color(self):
        attrs = [FeatureAttribution(feature_name="x", value=1.0, attribution=-0.5)]
        text = _attribution_lines(attrs, bar_width=10)
        styles = {span.style for span in text.spans}
        assert DECREASES_COLOR in styles
        assert INCREASES_COLOR not in styles

    def test_zero_attribution_counts_as_increasing_risk(self):
        # attribution >= 0.0 -> "increases risk", matching lime_explainer's
        # own _build_narrative convention (attribution >= 0.0 -> "up risk").
        attrs = [FeatureAttribution(feature_name="x", value=1.0, attribution=0.0)]
        text = _attribution_lines(attrs, bar_width=10)
        styles = {span.style for span in text.spans}
        assert INCREASES_COLOR in styles

    def test_directional_arrows_match_sign(self):
        attrs = [
            FeatureAttribution(feature_name="up", value=1.0, attribution=0.7),
            FeatureAttribution(feature_name="down", value=1.0, attribution=-0.7),
        ]
        plain = _attribution_lines(attrs, bar_width=10).plain
        assert "\u2191 up" in plain
        assert "\u2193 down" in plain

    def test_mixed_set_produces_both_colors(self):
        text = _attribution_lines(_sample_attributions(), bar_width=30)
        styles = {span.style for span in text.spans}
        assert INCREASES_COLOR in styles
        assert DECREASES_COLOR in styles

    def test_increases_color_is_red_and_decreases_is_blue(self):
        # Pin the literal colour choice, since the AC names colours by
        # name ("red" / "blue"), not just direction.
        assert "red" in INCREASES_COLOR
        assert "blue" in DECREASES_COLOR


# --------------------------------------------------------------------------- #
# AC: --no-color flag for piping to files                                     #
# --------------------------------------------------------------------------- #


class TestNoColor:
    def test_color_false_has_no_ansi_escapes(self):
        out = render_explanation(_sample_classification(), color=False)
        assert "\x1b[" not in out

    def test_color_true_has_ansi_escapes(self):
        out = render_explanation(_sample_classification(), color=True)
        assert "\x1b[" in out

    def test_no_color_output_still_contains_all_feature_names_and_bars(self):
        out = render_explanation(_sample_classification(), color=False)
        assert "dst_bytes" in out
        assert "#" in out  # bars still render without color

    def test_print_explanation_respects_no_color(self):
        buf = io.StringIO()
        print_explanation(_sample_classification(), color=False, file=buf)
        assert "\x1b[" not in buf.getvalue()
        assert "dst_bytes" in buf.getvalue()


# --------------------------------------------------------------------------- #
# General rendering behaviour                                                 #
# --------------------------------------------------------------------------- #


class TestRenderAttributions:
    def test_empty_attributions_list_renders_fallback_message(self):
        out = render_attributions([], color=False)
        assert "No feature attributions available." in out

    def test_narrative_is_included_when_provided(self):
        out = render_attributions(
            _sample_attributions(), narrative="Because reasons.", color=False
        )
        assert "Because reasons." in out

    def test_narrative_omitted_when_none(self):
        out = render_attributions(_sample_attributions(), narrative=None, color=False)
        assert "None" not in out

    def test_render_explanation_includes_alert_id_in_title(self):
        out = render_explanation(_sample_classification(), color=False)
        assert "alert-42" in out

    def test_render_attributions_works_directly_on_shap_output(self):
        # CNNExplainer.explain_features returns list[FeatureAttribution]
        # with no surrounding ThreatClassification -- confirm the renderer
        # doesn't require one.
        shap_style = [
            FeatureAttribution(feature_name="flow_duration", value=1023.0, attribution=1.4),
            FeatureAttribution(feature_name="fwd_packet_len_mean", value=512.0, attribution=-0.9),
        ]
        out = render_attributions(shap_style, title="Feature attributions", color=False)
        assert "flow_duration" in out
        assert "fwd_packet_len_mean" in out


# --------------------------------------------------------------------------- #
# AC: snapshot test                                                           #
# --------------------------------------------------------------------------- #


class TestSnapshot:
    def test_render_explanation_matches_fixture(self):
        expected = (FIXTURES_DIR / "explanation_render_no_color.txt").read_text(encoding="utf-8")
        actual = render_explanation(_sample_classification(), color=False)
        assert actual == expected
