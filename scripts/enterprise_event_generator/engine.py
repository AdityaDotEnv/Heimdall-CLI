"""Core event generation engine.

Orchestrates the network model, event templates, scenarios, and output writers
into the four generation modes: continuous, burst, scenario, replay.

Exposes runtime statistics via GeneratorStats.
"""

from __future__ import annotations

import json
import logging
import random
import signal
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .events import BENIGN_GENERATORS, GROUND_TRUTH_KEY, MALICIOUS_GENERATORS
from .network import EnterpriseNetwork
from .scenarios import SCENARIOS, ScenarioResult
from .writers import EventWriter

logger = logging.getLogger(__name__)


@dataclass
class GeneratorStats:
    """Mutable runtime statistics container, thread-safe via lock."""
    events_generated: int = 0
    events_written: int = 0
    events_failed: int = 0
    benign_count: int = 0
    malicious_count: int = 0
    scenarios_executed: int = 0
    start_time: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record_event(self, is_malicious: bool, written: bool) -> None:
        with self._lock:
            self.events_generated += 1
            if is_malicious:
                self.malicious_count += 1
            else:
                self.benign_count += 1
            if written:
                self.events_written += 1
            else:
                self.events_failed += 1

    def record_batch(self, total: int, written: int, malicious: int) -> None:
        with self._lock:
            self.events_generated += total
            self.events_written += written
            self.events_failed += (total - written)
            self.malicious_count += malicious
            self.benign_count += (total - malicious)

    def elapsed_seconds(self) -> float:
        return time.monotonic() - self.start_time if self.start_time else 0.0

    def events_per_second(self) -> float:
        elapsed = self.elapsed_seconds()
        return self.events_generated / elapsed if elapsed > 0 else 0.0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            elapsed = self.elapsed_seconds()
            return {
                "events_generated": self.events_generated,
                "events_written": self.events_written,
                "events_failed": self.events_failed,
                "benign_count": self.benign_count,
                "malicious_count": self.malicious_count,
                "scenarios_executed": self.scenarios_executed,
                "elapsed_seconds": round(elapsed, 2),
                "events_per_second": round(self.events_generated / elapsed, 2) if elapsed > 0 else 0,
                "malicious_ratio": round(self.malicious_count / self.events_generated, 4) if self.events_generated else 0,
            }


class EventEngine:
    """Central generation engine. Drives all four modes."""

    def __init__(
        self,
        net: EnterpriseNetwork,
        writer: EventWriter,
        rng: random.Random,
        *,
        events_per_second: float = 10.0,
        malicious_ratio: float = 0.05,
        scenario_interval_seconds: float = 300.0,
        duration_seconds: float = 0,  # 0 = infinite
    ) -> None:
        self.net = net
        self.writer = writer
        self.rng = rng
        self.eps = max(events_per_second, 0.1)
        self.malicious_ratio = max(0.0, min(1.0, malicious_ratio))
        self.scenario_interval = scenario_interval_seconds
        self.duration = duration_seconds
        self.stats = GeneratorStats()
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    def _check_duration(self) -> bool:
        if self.duration > 0 and self.stats.elapsed_seconds() > self.duration:
            logger.info("Duration limit reached (%.0fs)", self.duration)
            self.stop()
            return True
        return False

    def _generate_one_event(self) -> tuple[dict, bool]:
        """Generate a single event. Returns (event_dict, is_malicious)."""
        is_mal = self.rng.random() < self.malicious_ratio
        if is_mal:
            gen = self.rng.choice(MALICIOUS_GENERATORS)
            result = gen(self.net, self.rng)
            # Some malicious generators return list[dict], take first.
            if isinstance(result, list):
                return result[0] if result else ({}, True), True
            return result, True
        else:
            gen = self.rng.choice(BENIGN_GENERATORS)
            return gen(self.net, self.rng), False

    def _write_events(self, events: list[dict], is_malicious_flags: list[bool]) -> int:
        """Write events via writer, update stats. Returns written count."""
        written = self.writer.write_batch(events)
        mal_count = sum(is_malicious_flags)
        self.stats.record_batch(len(events), written, mal_count)
        return written

    # ── Continuous mode ─────────────────────────────────────────────────

    def run_continuous(self) -> None:
        """Generate ongoing enterprise activity at configured EPS."""
        logger.info("Continuous mode: %.1f EPS, malicious_ratio=%.2f", self.eps, self.malicious_ratio)
        self.stats.start_time = time.monotonic()
        interval = 1.0 / self.eps
        next_scenario_time = time.monotonic() + self.scenario_interval

        while not self.stopped:
            if self._check_duration():
                break

            # Periodically inject a full scenario.
            if time.monotonic() >= next_scenario_time and self.malicious_ratio > 0:
                self._inject_random_scenario()
                next_scenario_time = time.monotonic() + self.scenario_interval

            event, is_mal = self._generate_one_event()
            if event:
                result = self.writer.write(event)
                self.stats.record_event(is_mal, result.ok)

            # Rate limiting.
            time.sleep(interval)

    # ── Burst mode ──────────────────────────────────────────────────────

    def run_burst(self, burst_size: int = 500, burst_malicious_ratio: float | None = None) -> None:
        """Generate a short spike of events at maximum speed."""
        mal_ratio = burst_malicious_ratio if burst_malicious_ratio is not None else self.malicious_ratio
        logger.info("Burst mode: %d events, malicious_ratio=%.2f", burst_size, mal_ratio)
        self.stats.start_time = time.monotonic()

        events = []
        flags = []
        for _ in range(burst_size):
            if self.stopped:
                break
            is_mal = self.rng.random() < mal_ratio
            if is_mal:
                gen = self.rng.choice(MALICIOUS_GENERATORS)
                result = gen(self.net, self.rng)
                if isinstance(result, list):
                    events.extend(result)
                    flags.extend([True] * len(result))
                else:
                    events.append(result)
                    flags.append(True)
            else:
                gen = self.rng.choice(BENIGN_GENERATORS)
                events.append(gen(self.net, self.rng))
                flags.append(False)

        self._write_events(events, flags)
        logger.info("Burst complete: %d events generated", len(events))

    # ── Scenario mode ───────────────────────────────────────────────────

    def run_scenario(self, scenario_names: list[str] | None = None) -> None:
        """Execute one or more named attack scenarios."""
        names = scenario_names or list(SCENARIOS.keys())
        logger.info("Scenario mode: executing %s", names)
        self.stats.start_time = time.monotonic()

        for name in names:
            if self.stopped:
                break
            if name not in SCENARIOS:
                logger.warning("Unknown scenario '%s', skipping", name)
                continue
            self._run_scenario(name)

    def _run_scenario(self, name: str) -> ScenarioResult:
        scenario_fn = SCENARIOS[name]
        result = scenario_fn(self.net, self.rng)
        logger.info("Scenario '%s': %d events, phases=%s",
                     result.name, len(result.events), result.attack_phases)
        written = self.writer.write_batch(result.events)
        # Count malicious events from the ground-truth labels rather than
        # assuming every event in a scenario is an attack. The
        # phishing-credential scenario deliberately mixes in benign
        # lookalikes, and counting those as malicious would report a
        # malicious_ratio of 1.0 for a stream that is nothing of the sort --
        # which is precisely the number a false-alarm evaluation depends on.
        # Scenarios without labels keep the old all-malicious assumption.
        malicious = sum(
            1 for event in result.events
            if event.get(GROUND_TRUTH_KEY, {"malicious": True}).get("malicious", True)
        )
        self.stats.record_batch(len(result.events), written, malicious)
        with self.stats._lock:
            self.stats.scenarios_executed += 1
        return result

    def _inject_random_scenario(self) -> None:
        name = self.rng.choice(list(SCENARIOS.keys()))
        logger.info("Injecting scenario: %s", name)
        self._run_scenario(name)

    # ── Replay mode ─────────────────────────────────────────────────────

    def run_replay(self, replay_path: str, replay_rate: float | None = None) -> None:
        """Replay previously recorded events from a JSONL file."""
        path = Path(replay_path)
        if not path.exists():
            logger.error("Replay file not found: %s", path)
            return

        rate = replay_rate if replay_rate is not None else self.eps
        interval = 1.0 / rate if rate > 0 else 0
        logger.info("Replay mode: %s at %.1f EPS", path, rate)
        self.stats.start_time = time.monotonic()

        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                if self.stopped:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    self.stats.record_event(False, False)
                    continue
                result = self.writer.write(event)
                # Guess malicious from rule level.
                level = event.get("rule", {}).get("level", 0)
                self.stats.record_event(level >= 8, result.ok)
                if interval > 0:
                    time.sleep(interval)

        logger.info("Replay complete: %d events", self.stats.events_generated)

    # ── Save for replay ─────────────────────────────────────────────────

    def save_events(self, events: list[dict], path: str | Path) -> None:
        """Save events to a JSONL file for later replay."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, default=str) + "\n")
        logger.info("Saved %d events to %s", len(events), p)
