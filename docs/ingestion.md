# Continuous ingestion and threat-intelligence enrichment

Heimdall polls Wazuh on its own. There is no need to run `ingest <file>` by
hand — that command still exists for replaying a capture, but the normal path
is automatic:

```text
Wazuh alerts.json
      ↓  AlertFileReader (incremental, rotation-safe)
Deduplication  (AlertStore: first write of an id wins)
      ↓
Investigation queue  (bounded, non-blocking)
      ↓
LangGraph investigation
      ↓  enrich node → Threat Intelligence
```

Polling starts automatically when the agent starts, which is what
`scripts/start_services.sh` launches (`python -m agent`). Type `status` in the
REPL to see throughput and queue state.

---

## 1. Ingestion

| Knob | Default | Meaning |
|---|---|---|
| `WAZUH_ALERTS_JSON_PATH` | `/var/ossec/logs/alerts/alerts.json` | File to tail |
| `WAZUH_POLL_INTERVAL_SECONDS` | `5` | Seconds between polls |
| `AUTO_INVESTIGATE` | `1` | `0` queues alerts without investigating them |

**Incremental, not repeated.** `AlertFileReader` tracks `(inode, offset,
head-signature)` rather than a byte offset, so it survives Wazuh's log
rotation and never re-reads what it has already consumed. A partially written
trailing line is left alone until the next poll.

**Deduplication is the store's decision.** `AlertStore` keeps the first write
of an alert id, and the pipeline asks it which alerts are genuinely new before
queueing. This matters: `save_all` returns *how many* rows it inserted, not
which ones, so a duplicate sitting anywhere but the front of a batch would
otherwise cause the wrong alerts to be queued.

**The queue is bounded and never blocks.** Polling, deduplication and
investigation run on background threads, so the REPL prompt stays responsive
while an investigation is in flight. If the queue fills, the newest alert is
dropped and counted in `status` — losing telemetry visibly is better than
blocking intake or growing without limit.

**Failures do not stop the loop.** An unreadable file, a malformed line or a
locked database is counted, surfaced through `status`, and retried on the next
poll. A failing investigation does not kill the worker.

### `status`

```text
Ingestion: running (every 5s)
  Polls: 8  Read: 4  New: 3  Duplicates: 1
  Throughput: 123.91 alerts/min
  Queue depth: 0  Investigated: 3  Failed: 0
```

---

## 2. Threat-intelligence enrichment

Enrichment is a node in the investigation graph, between `ingest` and
`detect`:

```text
ingest → enrich → detect → explain → reason → [forensics] → report
```

Putting it in the graph rather than in the intake loop means an alert gets the
same enrichment however it arrives — polled, manually ingested, or replayed —
and a slow provider delays one investigation instead of stalling intake.

### What gets looked up

| Source | Indicators |
|---|---|
| `alert.source_ip`, `alert.dest_ip` | IPv4 |
| `raw_log`, `full_log`, `rule_description` | URLs, MD5/SHA-1/SHA-256 hashes, IPv4 |

Only **globally routable** addresses are queried. Private, loopback,
link-local, multicast, reserved and RFC 5737 documentation ranges are skipped:
no external feed knows anything about `10.0.0.5`, so querying one wastes a
rate-limit slot and leaks internal addressing to a third party.

> Note: the repository's synthetic fixtures use `203.0.113.x`, which is a
> documentation range. Those alerts therefore produce **no** enrichment. That
> is correct behaviour on demo data, not a gap.

Indicators are deduplicated and capped (10 by default) so one noisy log line
cannot exhaust a provider's rate limit.

### Caching and rate limiting

Both are handled by the existing `TIClient`: a SQLite or Redis cache
(`TI_CACHE_BACKEND`, `TI_CACHE_TTL_SECONDS`) and a per-source limiter
(`TI_RATE_LIMIT_PER_MINUTE`). The enrichment result records `cache_hits`, so
cache effectiveness is visible rather than assumed.

Set `TI_ENABLED=false` to turn enrichment off; the node then reports an
explicit skip.

### Failure is never fatal

Threat intelligence is a third-party network dependency, so the `enrich` node
can only ever **skip**, never error:

| Situation | Result |
|---|---|
| No TI client configured | skipped: `no threat-intel client configured` |
| Alert has no routable indicators | skipped: `no enrichable indicators on this alert` |
| Provider unreachable / 429 / timeout | skipped, with the provider's error in the detail |
| One of several indicators fails | the rest are kept; the failure is recorded |

Enrichment lands on `InvestigationState.enrichment`:

```json
{
  "indicator_count": 2,
  "indicators_requested": 2,
  "cache_hits": 1,
  "malicious_count": 1,
  "max_score": 93.0,
  "flagged_indicators": ["45.33.32.156"],
  "indicators": [ ... full ThreatIntelResult payloads ... ]
}
```

---

## 3. Tests

```bash
python -m pytest tests/ingestion tests/orchestration/test_enrichment.py -q
```

Covers incremental reads, duplicate handling (including a duplicate in the
middle of a batch), queue back-pressure, background threading and clean
shutdown, a failing investigation not killing the worker, indicator selection,
and every enrichment failure mode.
