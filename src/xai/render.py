"""Terminal rendering for SHAP/LIME feature attributions (issue: "Build
explanation renderer for terminal output").

Turns a ``ThreatClassification`` (or a bare ``list[FeatureAttribution]``)
into the "Feature attributions" panel described in DESIGN.md's Terminal UI
aesthetics section and information hierarchy (item 5: "Top explanation
features — indented, with directional arrows (up increases risk, down
decreases risk)").

Colour follows DESIGN.md's fixed semantic palette rather than inventing a
new one: risk-increasing features use the same red used for critical/
malicious verdicts (``bright_red``), risk-decreasing features use the same
blue used for system/status messages (``steel_blue``) — matching this
issue's "red for risk-increasing, blue for risk-decreasing" requirement
while staying inside the palette Rich renders everything else with.

Rendering goes through Rich (per DESIGN.md: "applied via Rich's colour
system"), not raw ANSI escapes, so it composes with the rest of the
terminal interface. ``--no-color`` is implemented via Rich's ``no_color``
so piped/redirected output degrades to plain text instead of raw escape
codes.
"""

from __future__ import annotations

import io
from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from rich.console import Console as _Console
    from rich.panel import Panel as _Panel
    from rich.text import Text as _Text
    from src.models import FeatureAttribution, ThreatClassification


def _rich():
    """Return (Console, Panel, Text) — imported on first call and cached.

    rich is a required runtime dependency (requirements.txt), but importing it
    at module load time prevents test collection in environments where it has
    not yet been installed.  Lazy import here keeps collection viable while
    preserving identical behaviour for production code and installed dev
    environments.
    """
    # Avoid the global-lookup overhead on subsequent calls by caching on the
    # module's namespace directly.
    if _rich._cache is None:
        from rich.console import Console  # noqa: PLC0415
        from rich.panel import Panel  # noqa: PLC0415
        from rich.text import Text  # noqa: PLC0415
        _rich._cache = (Console, Panel, Text)
    return _rich._cache


_rich._cache = None  # type: ignore[attr-defined]


# -- constants -------------------------------------------------------------- #

MAX_FEATURE_NAME_LEN = 30
"""Feature names longer than this are truncated with a trailing ellipsis (AC)."""

DEFAULT_BAR_WIDTH = 30
"""Bar chart width in characters, at the feature with the largest |attribution|."""

DEFAULT_PANEL_WIDTH = 100

INCREASES_COLOR = "bright_red"
"""Risk-increasing features — DESIGN.md's critical/malicious red."""

DECREASES_COLOR = "steel_blue"
"""Risk-decreasing features — DESIGN.md's system-message blue."""

_BAR_CHAR = "#"
"""Plain ASCII bar-fill character (AC: "ASCII bar chart")."""


# -- helpers ------------------------------------------------------------------ #


def _truncate(name: str, max_len: int = MAX_FEATURE_NAME_LEN) -> str:
    """Truncate ``name`` to ``max_len`` characters total, ellipsis included."""
    if len(name) <= max_len:
        return name
    return name[: max_len - 3] + "..."


def _bar(attribution: float, max_abs: float, width: int) -> str:
    """ASCII bar whose length is proportional to ``|attribution|`` relative
    to the largest ``|attribution|`` in the set being rendered (``max_abs``).
    """
    if max_abs <= 0 or width <= 0:
        return ""
    length = round(width * (abs(attribution) / max_abs))
    length = max(0, min(width, length))
    return _BAR_CHAR * length


def _attribution_lines(
    attributions: Sequence["FeatureAttribution"], bar_width: int
) -> "_Text":
    """Build the indented, colour-coded, directional-arrow lines for each
    feature attribution (DESIGN.md information-hierarchy item 5)."""
    _Console, _Panel, Text = _rich()
    max_abs = max((abs(fa.attribution) for fa in attributions), default=0.0)

    lines = Text()
    for fa in attributions:
        increases_risk = fa.attribution >= 0.0
        color = INCREASES_COLOR if increases_risk else DECREASES_COLOR
        arrow = "\u2191" if increases_risk else "\u2193"  # ↑ / ↓

        name = _truncate(fa.feature_name)
        bar = _bar(fa.attribution, max_abs, bar_width)

        lines.append(f"  {arrow} ", style=color)
        lines.append(f"{name:<{MAX_FEATURE_NAME_LEN}}  ", style=color)
        lines.append(f"{bar:<{bar_width}}  ", style=color)
        lines.append(f"{fa.attribution:+.3f}", style=color)
        lines.append(f"  (value={fa.value:.3g})\n", style="grey58")

    return lines


# -- public API ---------------------------------------------------------------- #


def render_attributions(
    attributions: Sequence["FeatureAttribution"],
    *,
    narrative: str | None = None,
    title: str = "Feature attributions",
    color: bool = True,
    bar_width: int = DEFAULT_BAR_WIDTH,
    width: int = DEFAULT_PANEL_WIDTH,
) -> str:
    """Render a list of ``FeatureAttribution`` (SHAP or LIME output) to a
    plain string containing the fully-composed "Feature attributions" panel.

    Parameters
    ----------
    attributions : Sequence[FeatureAttribution]
        Ranked feature contributions, as returned by ``CNNExplainer.
        explain_features`` (SHAP) or ``LSTMExplainer.explain_sequence``
        (LIME). Both share the same ``FeatureAttribution`` shape, so this
        renderer works unmodified for either.
    narrative : str, optional
        Plain-English explanation sentence (``ThreatClassification.
        explanation`` / the second element of ``LSTMExplainer.
        explain_sequence``'s return tuple), shown above the bars.
    color : bool
        ``False`` renders plain text with no ANSI escape codes at all —
        the ``--no-color`` acceptance criterion, for piping to files or
        non-colour terminals.
    bar_width : int
        Max bar length in characters, used by the feature with the
        largest ``|attribution|``; all other bars scale proportionally.
    width : int
        Panel width in columns, per DESIGN.md's 80-minimum/120-ideal rule.

    Returns
    -------
    str
        The rendered panel, including a trailing newline, ready to
        ``print()`` or write to a file.
    """
    Console, Panel, Text = _rich()
    body = Text()
    if narrative:
        body.append(narrative, style="bright_white")
        body.append("\n\n")

    if not attributions:
        body.append("No feature attributions available.", style="grey58")
    else:
        body.append_text(_attribution_lines(attributions, bar_width))

    panel = Panel(
        body,
        title=title,
        title_align="left",
        border_style="grey58",
        width=width,
    )

    console = Console(
        file=io.StringIO(),
        no_color=not color,
        color_system="truecolor" if color else None,
        width=width,
        highlight=False,
        legacy_windows=False,
    )
    console.print(panel)
    return console.file.getvalue()


def render_explanation(
    classification: "ThreatClassification",
    *,
    color: bool = True,
    bar_width: int = DEFAULT_BAR_WIDTH,
    width: int = DEFAULT_PANEL_WIDTH,
) -> str:
    """``render_attributions``, sourcing attributions/narrative/title from a
    ``ThreatClassification`` (the object ``LSTMDetector.predict_from_alerts``
    and ``POST /classify`` already produce)."""
    title = f"Feature attributions \u2014 alert {classification.alert_id}"
    provenance = getattr(classification, "explanation_provenance", None)
    if provenance is not None and not provenance.usable:
        # A failed explanation is reported as a failure, never as evidence.
        return render_attributions(
            [],
            narrative=f"Explanation unavailable ({provenance.explainer} failed: {provenance.failure_reason}).",
            title=title,
            color=color,
            bar_width=bar_width,
            width=width,
        )
    return render_attributions(
        classification.feature_attributions,
        narrative=classification.explanation,
        title=title,
        color=color,
        bar_width=bar_width,
        width=width,
    )


def print_explanation(
    classification: "ThreatClassification",
    *,
    color: bool = True,
    bar_width: int = DEFAULT_BAR_WIDTH,
    width: int = DEFAULT_PANEL_WIDTH,
    file=None,
) -> None:
    """Print ``render_explanation``'s output straight to ``file`` (default
    ``sys.stdout``) via a live ``Console`` that auto-detects whether the
    destination is a real terminal, so redirected/piped output is plain
    text even when ``color=True`` unless the terminal actually supports it.
    ``--no-color`` (``color=False``) always forces plain text regardless of
    destination.
    """
    Console, Panel, Text = _rich()
    title = f"Feature attributions \u2014 alert {classification.alert_id}"
    body = Text()
    provenance = getattr(classification, "explanation_provenance", None)
    if provenance is not None and not provenance.usable:
        body.append(
            f"Explanation unavailable ({provenance.explainer} failed: {provenance.failure_reason}).",
            style="yellow",
        )
        panel = Panel(body, title=title, title_align="left", border_style="grey58", width=width)
        Console(file=file, no_color=not color, width=width, highlight=False).print(panel)
        return
    if classification.explanation:
        body.append(classification.explanation, style="bright_white")
        body.append("\n\n")
    if not classification.feature_attributions:
        body.append("No feature attributions available.", style="grey58")
    else:
        body.append_text(_attribution_lines(classification.feature_attributions, bar_width))

    panel = Panel(body, title=title, title_align="left", border_style="grey58", width=width)

    console = Console(file=file, no_color=not color, width=width, highlight=False)
    console.print(panel)
