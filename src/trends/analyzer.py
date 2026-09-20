"""Turn windowed alert volume into a TrendAlert the team can act on.

The statistics decide *what* is anomalous; the language model only writes the
forward-looking narrative.  Severity, the watchlist and the anomaly set are
all derived by rule, so an analyst can reconstruct why a trend was raised
without replaying a model.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from src.models.alert import Alert
from src.models.trend_alert import (
    EntityVolume,
    TrendAlert,
    TrendSeverity,
    WatchlistEntry,
    WindowStats,
)
from src.trends.aggregation import DEFAULT_SIGMA, DEFAULT_WINDOWS, aggregate

logger = logging.getLogger(__name__)

# Severity rises with how far past the threshold the worst entity sits, not
# with raw volume: fifty alerts is routine on a busy estate and alarming on a
# quiet one, and the z-score already carries that context.
_SEVERITY_BANDS: tuple[tuple[float, TrendSeverity], ...] = (
    (5.0, TrendSeverity.CRITICAL),
    (3.5, TrendSeverity.HIGH),
    (2.0, TrendSeverity.ELEVATED),
)

# A trend spanning several windows is a sustained campaign rather than a
# momentary burst, which is worth one step more urgency.
_SUSTAINED_WINDOW_COUNT = 2

_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")

TREND_PROMPT = """You are a SOC lead reviewing alert trends across the estate.

Reference time: {ended_at}

Windowed alert volume per source IP:
{windows}

Source IPs that exceeded their window's mean + {sigma:g} standard deviations:
{anomalies}

Based on these trends, what threats should the team anticipate?

Answer in 2-3 short paragraphs of plain prose. Ground every claim in the
figures above; do not invent hosts, addresses or counts. If the data is too
thin to support a forecast, say so plainly rather than speculating.

Respond with JSON: {{"narrative": "<your paragraphs, separated by \\n\\n>"}}"""


class NarrativeClient(Protocol):
    """The slice of LLMClient this module needs, so tests need no HTTP."""

    def generate(self, prompt: str, model: str, **kwargs: Any) -> Any: ...


class TrendAnalyzer:
    """Detect emerging threat patterns across historical alerts."""

    def __init__(
        self,
        llm_client: NarrativeClient | None = None,
        model: str = "phi4-mini",
        sigma: float = DEFAULT_SIGMA,
        windows: Sequence[tuple[str, int]] = DEFAULT_WINDOWS,
    ) -> None:
        self.llm_client = llm_client
        self.model = model
        self.sigma = sigma
        self.windows = tuple(windows)

    def analyze(
        self,
        alerts: Iterable[Alert],
        *,
        ended_at: datetime | None = None,
        narrative: str | None = None,
    ) -> TrendAlert:
        """Build a TrendAlert from alert history ending at ``ended_at``."""
        alerts = list(alerts)
        ended_at = ended_at or datetime.now(timezone.utc)
        results = aggregate(alerts, ended_at=ended_at, windows=self.windows, sigma=self.sigma)

        window_stats = [result.stats for result in results]
        anomalies = [v for result in results for v in result.volumes if v.exceeds_threshold]
        notes = [note for result in results for note in result.notes]

        if narrative is None:
            narrative = self._request_narrative(ended_at, window_stats, anomalies)

        severity = self.severity_for(anomalies)
        watchlist = self.build_watchlist(alerts, anomalies)

        return TrendAlert(
            id=f"trend-{uuid.uuid4().hex[:12]}",
            generated_at=ended_at,
            severity=severity,
            title=self._title(anomalies, severity),
            windows=window_stats,
            anomalies=anomalies,
            watchlist=watchlist,
            narrative=narrative,
            notes=notes,
        )

    # --- rules ------------------------------------------------------------ #

    def severity_for(self, anomalies: Sequence[EntityVolume]) -> TrendSeverity:
        """Grade by the worst z-score, raised one band for sustained trends."""
        if not anomalies:
            return TrendSeverity.INFO

        worst = max(anomaly.z_score for anomaly in anomalies)
        severity = TrendSeverity.ELEVATED
        for floor, band in _SEVERITY_BANDS:
            if worst >= floor:
                severity = band
                break

        # An entity anomalous in several windows is sustained, not a blip.
        per_entity: dict[str, set[str]] = {}
        for anomaly in anomalies:
            per_entity.setdefault(anomaly.entity, set()).add(anomaly.window)
        if any(len(w) >= _SUSTAINED_WINDOW_COUNT for w in per_entity.values()):
            severity = self._escalate(severity)
        return severity

    @staticmethod
    def _escalate(severity: TrendSeverity) -> TrendSeverity:
        order = [TrendSeverity.INFO, TrendSeverity.ELEVATED, TrendSeverity.HIGH, TrendSeverity.CRITICAL]
        return order[min(order.index(severity) + 1, len(order) - 1)]

    def build_watchlist(
        self, alerts: Sequence[Alert], anomalies: Sequence[EntityVolume]
    ) -> list[WatchlistEntry]:
        """Recommend indicators to monitor: the anomalous IPs, plus domains
        seen in their own alerts.

        Domains are harvested only from alerts belonging to an anomalous IP.
        Pulling them from the whole corpus would fill the watchlist with the
        estate's ordinary traffic.
        """
        entries: list[WatchlistEntry] = []
        seen: set[tuple[str, str]] = set()

        ranked = sorted(anomalies, key=lambda a: a.z_score, reverse=True)
        counts: dict[str, int] = {}
        for anomaly in ranked:
            counts[anomaly.entity] = max(counts.get(anomaly.entity, 0), anomaly.count)

        for anomaly in ranked:
            key = ("ip", anomaly.entity)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                WatchlistEntry(
                    indicator_type="ip",
                    value=anomaly.entity,
                    reason=(
                        f"{anomaly.count} alerts in the {anomaly.window} window, "
                        f"{anomaly.z_score:.1f} sigma above the mean"
                    ),
                    observed_count=counts[anomaly.entity],
                )
            )

        anomalous_ips = {anomaly.entity for anomaly in anomalies}
        for alert in alerts:
            if alert.source_ip not in anomalous_ips:
                continue
            for domain in self._domains_in(alert):
                key = ("domain", domain)
                if key in seen:
                    continue
                seen.add(key)
                entries.append(
                    WatchlistEntry(
                        indicator_type="domain",
                        value=domain,
                        reason=f"Seen in alerts from anomalous source {alert.source_ip}",
                        observed_count=1,
                    )
                )
        return entries

    @staticmethod
    def _domains_in(alert: Alert) -> list[str]:
        haystack = " ".join(filter(None, (alert.rule_description, alert.raw_log, alert.location)))
        found: list[str] = []
        for candidate in _DOMAIN.findall(haystack):
            # An IPv4 literal matches the domain shape; keep them apart so a
            # watchlist entry is not mislabelled.
            if _IPV4.fullmatch(candidate) or candidate.lower() in found:
                continue
            found.append(candidate.lower())
        return found

    @staticmethod
    def _title(anomalies: Sequence[EntityVolume], severity: TrendSeverity) -> str:
        if not anomalies:
            return "No emerging alert-volume trends detected"
        entities = {anomaly.entity for anomaly in anomalies}
        worst = max(anomalies, key=lambda a: a.z_score)
        subject = (
            f"{len(entities)} source IPs" if len(entities) > 1 else f"source IP {worst.entity}"
        )
        return (
            f"{severity.value.title()}: {subject} above normal alert volume "
            f"(peak {worst.z_score:.1f} sigma in {worst.window})"
        )

    # --- narrative -------------------------------------------------------- #

    def _request_narrative(
        self,
        ended_at: datetime,
        windows: Sequence[WindowStats],
        anomalies: Sequence[EntityVolume],
    ) -> str | None:
        """Ask the model what to anticipate, returning None rather than raising."""
        if self.llm_client is None:
            return None

        prompt = TREND_PROMPT.format(
            ended_at=ended_at.isoformat(),
            sigma=self.sigma,
            windows="\n".join(
                f"  {w.window}: {w.total_alerts} alerts across {w.entity_count} source IPs "
                f"(mean {w.mean:.1f}, sigma {w.stdev:.1f}, threshold {w.threshold:.1f})"
                for w in windows
            )
            or "  (no windows)",
            anomalies="\n".join(
                f"  {a.entity}: {a.count} alerts in {a.window} ({a.z_score:.1f} sigma)"
                for a in anomalies
            )
            or "  (none exceeded threshold)",
        )
        try:
            result = self.llm_client.generate(prompt, model=self.model, json_format=True)
            return _parse_narrative(getattr(result, "text", ""))
        except Exception as exc:
            # The statistics are the substance; losing the prose is survivable.
            logger.warning("trend narrative generation failed, continuing without it: %s", exc)
            return None


def backtest(
    alerts: Sequence[Alert],
    *,
    days: int = 7,
    step_hours: int = 1,
    analyzer: TrendAnalyzer | None = None,
    ended_at: datetime | None = None,
) -> list[TrendAlert]:
    """Replay history hour by hour and collect every trend that would have fired.

    The analyser is run at each step against only the alerts that existed at
    that moment, so a detection cannot be credited to data that had not
    arrived yet. Narrative generation is skipped: a backtest is about whether
    the statistics catch the incident, and calling a model thousands of times
    would dominate the runtime without changing the answer.
    """
    analyzer = analyzer or TrendAnalyzer()
    if not alerts:
        return []

    ordered = sorted(alerts, key=lambda a: _utc(a.ts))
    end = _utc(ended_at) if ended_at is not None else _utc(ordered[-1].ts)
    start = end - timedelta(days=days)

    fired: list[TrendAlert] = []
    cursor = start
    step = timedelta(hours=step_hours)
    while cursor <= end:
        visible = [alert for alert in ordered if _utc(alert.ts) < cursor]
        if visible:
            trend = analyzer.analyze(visible, ended_at=cursor, narrative="")
            if trend.anomalies:
                fired.append(trend)
        cursor += step
    return fired


def _parse_narrative(text: str) -> str | None:
    """Pull the narrative out of the model's reply, tolerating bare prose."""
    import json

    cleaned = (text or "").strip()
    if not cleaned:
        return None
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError:
        return cleaned
    if isinstance(payload, dict):
        for key in ("narrative", "answer", "summary"):
            if isinstance(payload.get(key), str) and payload[key].strip():
                return payload[key].strip()
        return None
    return cleaned


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
