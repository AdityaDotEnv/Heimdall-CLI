"""Sliding-window aggregation of alert volume per source IP.

Alerts are bucketed into 1h, 6h and 24h windows ending at a reference time,
counted per source IP, and each IP's volume compared against the spread of
volumes across all IPs in that same window.

A note on the 2-sigma rule this feeds: for a population of n values, the
largest possible z-score is sqrt(n - 1).  Below six source IPs in a window,
*nothing* can exceed mean + 2*sigma no matter how extreme it is, so the rule
is not merely insensitive there -- it is arithmetically inert.  Windows under
:data:`MIN_ENTITIES_FOR_SIGMA` are therefore reported as unjudgeable rather
than quietly returning "no anomalies", which would read as an all-clear.
"""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from src.models.alert import Alert
from src.models.trend_alert import EntityVolume, WindowStats

# Windows the acceptance criteria call for, shortest first.
DEFAULT_WINDOWS: tuple[tuple[str, int], ...] = (("1h", 3_600), ("6h", 21_600), ("24h", 86_400))

DEFAULT_SIGMA = 2.0

# Below this many distinct source IPs, sqrt(n-1) <= 2 and the 2-sigma test
# cannot fire for any value. Six is the arithmetic floor; eight gives the
# estimate enough spread to be worth acting on.
MIN_ENTITIES_FOR_SIGMA = 8

# How many contributing alert IDs to keep per anomaly, so an analyst can jump
# straight from the trend to the underlying events.
SAMPLE_ALERT_IDS = 5

# The 2-sigma rule alone is not deployable. Measured against pure noise -- a
# quiet estate where each IP logs 0-3 alerts an hour -- it fires on 6.5% of
# windows, and what it flags is typically a volume of three. Small counts give
# a tiny sigma, so ordinary variation clears the threshold constantly.
#
# Two further conditions make it usable, and both are needed:
#   * an absolute floor, because a handful of alerts is not a campaign whatever
#     its z-score; and
#   * a multiple of the window mean, because a fixed floor that silences the
#     1h window sits below the *normal* per-IP volume of the 24h one (roughly
#     23-44 alerts on the same estate), where it would silence nothing.
MIN_ANOMALY_COUNT = 10
MIN_RATIO_TO_MEAN = 3.0


class WindowResult(NamedTuple):
    """One window's statistics plus every entity measured within it.

    ``notes`` is a list because a window can be unjudgeable for more than one
    reason at once, and dropping a caveat is exactly the failure this layer
    exists to avoid.
    """

    stats: WindowStats
    volumes: list[EntityVolume]
    notes: list[str]


def max_possible_z(entity_count: int) -> float:
    """The largest z-score achievable with ``entity_count`` values.

    Exposed because it is the reason a window can be unjudgeable: a caller
    reporting "no anomalies" should be able to say whether that means
    "nothing stood out" or "nothing could have".
    """
    return (entity_count - 1) ** 0.5 if entity_count > 1 else 0.0


def alerts_in_window(
    alerts: Iterable[Alert], *, ended_at: datetime, window_seconds: int
) -> list[Alert]:
    """Alerts whose timestamp falls in [ended_at - window, ended_at).

    The end is exclusive so adjacent windows never double-count an alert
    sitting exactly on the boundary.
    """
    ended_at = _as_utc(ended_at)
    started_at = ended_at - timedelta(seconds=window_seconds)
    return [alert for alert in alerts if started_at <= _as_utc(alert.ts) < ended_at]


def aggregate_window(
    alerts: Iterable[Alert],
    *,
    ended_at: datetime,
    window: str,
    window_seconds: int,
    sigma: float = DEFAULT_SIGMA,
) -> WindowResult:
    """Count alerts per source IP in one window and flag the outliers."""
    ended_at = _as_utc(ended_at)
    started_at = ended_at - timedelta(seconds=window_seconds)
    in_window = alerts_in_window(alerts, ended_at=ended_at, window_seconds=window_seconds)

    by_entity: dict[str, list[str]] = {}
    for alert in in_window:
        # An alert with no source IP cannot be attributed to an origin, so it
        # counts toward volume totals but not toward any entity's series.
        if alert.source_ip:
            by_entity.setdefault(alert.source_ip, []).append(alert.id)

    counts = {entity: len(ids) for entity, ids in by_entity.items()}
    entity_count = len(counts)
    total_alerts = len(in_window)

    if entity_count == 0:
        stats = WindowStats(
            window=window, window_seconds=window_seconds, started_at=started_at, ended_at=ended_at,
            entity_count=0, total_alerts=total_alerts, mean=0.0, stdev=0.0, threshold=0.0,
        )
        notes = [] if total_alerts == 0 else [f"{window}: {total_alerts} alerts carried no source IP"]
        return WindowResult(stats, [], notes)

    values = list(counts.values())
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values) if entity_count > 1 else 0.0
    threshold = mean + sigma * stdev

    judgeable = entity_count >= MIN_ENTITIES_FOR_SIGMA and stdev > 0.0
    notes: list[str] = []
    anonymous = total_alerts - sum(values)
    if anonymous > 0:
        notes.append(f"{window}: {anonymous} alerts carried no source IP")
    if entity_count < MIN_ENTITIES_FOR_SIGMA:
        notes.append(
            f"{window}: only {entity_count} source IP(s); the largest achievable z-score is "
            f"{max_possible_z(entity_count):.2f}, so a {sigma:g}-sigma test cannot fire here"
        )
    elif stdev == 0.0:
        notes.append(f"{window}: every source IP had identical volume, so there is no spread to judge against")

    # Volume an entity must reach before a z-score is worth acting on.
    floor = max(MIN_ANOMALY_COUNT, MIN_RATIO_TO_MEAN * mean)

    volumes: list[EntityVolume] = []
    for entity, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        z = (count - mean) / stdev if stdev > 0 else 0.0
        volumes.append(
            EntityVolume(
                entity=entity,
                window=window,
                count=count,
                z_score=round(z, 3),
                exceeds_threshold=bool(judgeable and count > threshold and count >= floor),
                sample_alert_ids=by_entity[entity][:SAMPLE_ALERT_IDS],
            )
        )

    stats = WindowStats(
        window=window, window_seconds=window_seconds, started_at=started_at, ended_at=ended_at,
        entity_count=entity_count, total_alerts=total_alerts,
        mean=round(mean, 3), stdev=round(stdev, 3), threshold=round(threshold, 3),
    )
    return WindowResult(stats, volumes, notes)


def aggregate(
    alerts: Iterable[Alert],
    *,
    ended_at: datetime | None = None,
    windows: Sequence[tuple[str, int]] = DEFAULT_WINDOWS,
    sigma: float = DEFAULT_SIGMA,
) -> list[WindowResult]:
    """Aggregate every configured window against one reference time."""
    alerts = list(alerts)
    ended_at = _as_utc(ended_at) if ended_at is not None else datetime.now(timezone.utc)
    return [
        aggregate_window(
            alerts, ended_at=ended_at, window=label, window_seconds=seconds, sigma=sigma
        )
        for label, seconds in windows
    ]


def _as_utc(value: datetime) -> datetime:
    """Treat a naive timestamp as UTC; alerts are normalised at ingest."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
