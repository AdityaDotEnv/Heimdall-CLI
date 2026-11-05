# Continuous ingestion and the application lifecycle

*Issue #155 (QoL#4). Code: `src/ingestion/sources.py`,
`src/ingestion/supervisor.py`. Tests: `tests/ingestion/`.*

Heimdall used to require `alerts [count]` to be re-run to see new events, and
polled exactly one source. It now runs every configured source continuously and
shuts them all down through `quit`.

## What was there before

| | Shape | Health reporting |
|---|---|---|
| Wazuh | synchronous `read_new_alerts()`, persisted file offset | none |
| journalctl, osquery, replay | async generators yielding `LogEvent` | none |
| `IngestionPipeline` | one reader, one poll thread | aggregate counters only |

Two incompatible shapes, no shared notion of health, and nothing recorded when
a source had last actually delivered anything.

## The source interface

`TelemetrySource` is poll-based and normalises to `Alert`, which is what the
store holds. Poll-based because the supervisor is threaded and the REPL is
synchronous; the async collectors are bridged by `CollectorSource`, which runs
the generator on its own event loop and buffers into a bounded queue that
`poll()` drains.

A subclass implements three things:

```python
class MySource(TelemetrySource):
    name = "my-source"

    def check_available(self) -> tuple[bool, str]:
        """Can this run, and why not when it cannot."""

    def read(self) -> list[Alert]:
        """One cycle, normalised. Empty is normal, not an error."""

    def close(self) -> None:
        """Release subprocesses and handles. Safe to call twice."""
```

Counters, timestamps and error isolation live in the base class, so every
source reports health the same way and no subclass has to remember to.

| Source | Reads | Unavailable when |
|---|---|---|
| `WazuhFileSource` | the manager's `alerts.json`, via `AlertFileReader` | the path is unset, missing, a directory, or unreadable |
| `CollectorSource` | any async `LogCollector` | its required binary is not on `PATH` |
| `ReplaySource` | a JSONL file of captured alerts, once | the file does not exist |

### Health

`SourceHealth` carries `state`, `polls`, `events_read`, `alerts_new`,
`duplicates`, `errors`, `last_error`, `last_poll_at` and **`last_success_at`**.

That last field exists because *running* and *delivering* are different states.
A source that has polled four hundred times and read nothing since Tuesday
looks healthy by every other measure.

| State | Meaning |
|---|---|
| `running` | started and being polled |
| `unavailable` | a prerequisite is absent. Not started, not retried — a missing binary will still be missing in five seconds |
| `failed` | 3+ consecutive errors. **Still polled**, because the usual cause is transient and it should recover on its own |
| `stopped` | shut down |

## The supervisor

```python
from src.ingestion.supervisor import IngestionSupervisor, build_sources

supervisor = IngestionSupervisor(
    store=alert_store,
    sources=build_sources(settings),
    investigate=investigate_one,
    poll_interval_seconds=5.0,
)
healths = supervisor.start()   # reports which sources could not start, and why
...
supervisor.stop()
```

Four properties, each with a test:

**One failing source does not affect the others.** Every source gets its own
thread and its own `try`/`except`. A journalctl collector dying must not stop
Wazuh alerts arriving.

**Starting twice does not start twice.** `start()` is idempotent under a lock.
Two poll threads on one source means duplicate reads and two readers competing
for one file offset.

**Shutdown is ordered.** Signal, join the poll threads, join the worker, *then*
close the sources. Closing a handle a thread is still reading is how a
subprocess gets orphaned — a test asserts `close` comes after the last `read`.

**Deduplication is the store's decision.** A source has no authority on what it
has already delivered; the uniqueness constraint does. The supervisor asks the
store and tells each source what was actually accepted, which makes duplicate
counts real rather than guessed.

`poll_once()` drives one cycle synchronously, so tests and the REPL can be
deterministic instead of racing the background threads.

## Commands

| Command | Purpose |
|---|---|
| `watch [seconds]` | Live ingestion health and newest alerts. **Ctrl+C returns to the prompt** |
| `sources` | Per-source health when running; otherwise what each source has contributed historically |
| `status` | Aggregate throughput, queue depth, and a source summary line |
| `alerts [count]` | **Manual historical query.** Not needed to refresh anything |
| `quit` | Orderly shutdown of everything above |

`watch` catches `KeyboardInterrupt` itself. Ctrl+C means *stop watching*, not
*exit* — conflating them loses the session, and the issue is explicit that
`quit` stays the application's exit.

## Configuration

| Setting | Default | Effect |
|---|---|---|
| `WAZUH_ALERTS_JSON_PATH` | from config | The Wazuh source's file. Unset disables that source |
| `WAZUH_POLL_INTERVAL_SECONDS` | `5` | Poll interval for every source |
| `AUTO_INVESTIGATE` | `1` | `0` ingests without running investigations |
| `TELEMETRY_SOURCES` | *empty* | Comma-separated allow-list, e.g. `wazuh,journalctl`. Empty means every configured source |

On startup the REPL prints how many sources started, and names each one that
could not with the reason:

```
Continuous ingestion started: 1 of 3 source(s), every 5s.
Type 'sources' for detail or 'watch' for live updates.
  journalctl unavailable: journalctl is not installed or not on PATH
  osquery unavailable: osqueryi is not installed or not on PATH
```

Knowing that at the moment monitoring begins is the point — not when you later
wonder why no endpoint telemetry arrived.

## Normalisation

A log line is not an alert, and `log_event_to_alert` does not pretend
otherwise:

- **Severity comes from the source's own priority**, never from reading the
  message. A line containing "CRITICAL BREACH" at journal priority `info` stays
  `info`. There is a test for exactly that.
- **An unparseable priority becomes `info`**, not something higher. Guessing
  upward manufactures incidents out of noise.
- Nothing here decides anything is malicious. Detection and triage do that
  downstream, on the normalised record.
- The full raw line is kept in `raw_log`; only the description is truncated.

## What is not addressed

- **`tshark` is not wired as a source.** Network capture exists
  (`src/network`) but produces flows rather than alerts, and mapping a flow to
  an `Alert` is a modelling decision beyond this issue. `CollectorSource`
  accepts it the moment that mapping exists.
- **`CollectorSource.close()` cannot interrupt a blocked read.** The generator
  is waiting on subprocess I/O and will not see the stop flag until it yields,
  so `close()` joins briefly and leaves the daemon thread to die with the
  process. The alternative — killing a subprocess mid-line — is worse. This
  means a `quit` while journalctl is mid-read may leave the thread for a second
  or two; it does not leave a process after exit.
- **No backpressure to the source.** A full investigation queue drops the
  newest alert and increments `dropped_queue_full`. Visible loss beats
  invisible memory growth, but a source that could be told to slow down would
  be better.
- **The GUI half of "visible without manual refresh" is QoL#8.** The data is
  persisted and the CLI reads it live; no dashboard exists yet.

## Related

- `docs/alert_retrieval.md` — querying what was ingested (#153)
- `docs/ingestion.md` — the original single-source pipeline
- `docs/configuration.md` — all settings
