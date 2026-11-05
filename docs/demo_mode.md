# Demo mode

*Issue #152 (QoL#1). Code: `src/demo/`. Tests: `tests/demo/`.*

Two clearly distinguishable operating modes. **NORMAL** runs against configured
telemetry and the operational database. **DEMO** runs repeatable scenarios
against synthetic data in an isolated database, with the mode visible everywhere
an operator looks.

## The failure this prevents

Demonstration scenarios lived outside the application, and there was no notion
of "we are currently showing a demo". That combination has one bad outcome:
synthetic events reaching the operational database, or an operator reading a
demo verdict as a real finding. Either is worse than having no demo at all.

## Commands

```
heimdall> demo --list              every registered scenario
heimdall> demo <name>              run one, through the real pipeline
heimdall> demo <name> --live       use a reachable model instead of the stand-in
heimdall> demo <name> --seed 11    change the scenario seed
heimdall> demo --reset             clear demo data
heimdall> mode                     show the current mode
heimdall> mode normal              leave demo mode explicitly
```

`demo --list` is **generated from the registry**, so it cannot list something
that does not exist. Adding a scenario is one `DemoScenario(...)` entry and
needs no change to the REPL parser — the same reasoning as the command registry
in #154.

## The registered scenarios

| Name | Category | Demonstrates |
|---|---|---|
| `benign-activity` | benign | false-alarm handling: out-of-hours access and bulk reads are not an incident |
| `brute-force` | suspicious | detection and correlation of a repeated-failure burst |
| `phishing-credential` | malicious | the full response path: correlate, triage, propose, approve, execute, audit, roll back |
| `multi-stage-attack` | incident | alert reduction: many related alerts presented as one case |
| `ransomware` | malicious | a different attack producing a different containment decision |
| `forensic-investigation` | forensic | provenance-labelled explanation and ATT&CK-referenced recommendations |
| `degraded-evidence` | degraded | the fail-safe: confidence alone does not carry a verdict |

**`degraded-evidence` is the most useful one** for anybody deciding whether to
trust the system. An alert arrives with no rule, no host, no address and no raw
log; a model claims 99% confidence; the verdict comes out
`insufficient_evidence` and nothing is contained.

There is deliberately **no controlled-live scenario**. That needs the lab in
#156, and listing it before it exists would make the listing untrustworthy —
after which an operator stops reading it.

## Three guarantees

### 1. The mode is never switched silently

`enter_demo_mode` and `leave_demo_mode` are the only transitions. Each returns
what changed, each is announced, and each is appended to a history that `mode`
prints. Nothing infers the mode from a flag on a scenario.

`demo <name>` enters demo mode for the duration of that run and **returns to
normal afterwards, including when the run fails** — a test asserts the session
is handed back even when the handler raises.

### 2. Demo data lives somewhere else

`demo_dsn()` derives an isolated database from the operational one and
**refuses to return the operational DSN unchanged**:

| Operational | Demo |
|---|---|
| `sqlite:///alerts.db` | `sqlite:///alerts-demo.db` |
| `postgresql://…/heimdall` | same database, `search_path=heimdall_demo` |
| `mysql://…` | **refused** — no isolation strategy, so no demo |

`assert_isolated()` is called before any demo write and before any reset. The
reset case is the important one: a reset pointed at the operational database
would delete real alerts, so it is made impossible rather than merely
discouraged. A test writes a real alert, runs `demo --reset`, and asserts the
real alert survives.

### 3. Every demo record is self-labelling

Isolation is the primary defence but not the only one. Every demo alert's
`source` carries a `demo:` prefix, so an event that somehow reached the wrong
database still announces itself — and the `alerts` table marks such rows with a
`DEMO` badge plus a count line. "Which database is this" is exactly the question
nobody asks until it is too late.

## Where the mode is visible

| Surface | How |
|---|---|
| Startup banner | A filled amber block: `DEMO MODE — SYNTHETIC DATA`, plus a `Mode:` line |
| REPL prompt | `heimdall (DEMO)>` in amber, on **every line** |
| `mode` | Full status, with the transition history |
| `demo <name>` | An amber panel naming the scenario and its data provenance |
| `alerts` | A `DEMO` badge per synthetic row, and a count line above the summary |
| Demo results | `synthetic: true` and a note that it is not a measurement of production behaviour |

The prompt matters most: an operator who scrolled past the banner must still be
able to tell. Amber for demo, blue for normal, as the issue asks.

## Data provenance is kept distinct

| Provenance | What it means |
|---|---|
| `synthetic` | generated now; not real telemetry |
| `replayed` | from a sanitised capture; historical, not live |
| `controlled-live` | **real** telemetry from a controlled exercise; the host is in scope |

Each carries a caution string that is printed with the scenario. The third is
defined but unused until #156 exists.

## The scenarios use the real pipeline

A demo with its own parallel code path demonstrates the demo, not the product.
So each scenario ingests through the production `AlertStore`, correlates with
the production `EntityCorrelator`, and goes through the production
`ApprovalGate` and hash-chained `AuditLog`. Only the *destination* differs.

Three safeguards, implemented rather than intended:

- **No disruptive remediation runs automatically.** The demo uses
  `SimulatedBackend` and the gate's normal rules; a HIGH-tier action waits for a
  decision exactly as in production, and the demo answers it explicitly on the
  operator's behalf rather than widening policy to avoid the question.
- **Dependencies are reported before execution begins.** A missing required
  dependency raises before the handler is reached — halfway through a
  demonstration is the worst time to find out.
- **Failures are reported as outcomes**, with what did and did not happen. A
  benign control that gets escalated is recorded as a **failure**, not dressed
  up as a success.

Triage is deterministic unless `--live` is passed, because a demonstration that
changes its verdict between rehearsal and performance is not a demonstration. A
test runs the same scenario twice at one seed and asserts identical results.

## Launching in demo mode

```bash
HEIMDALL_DEMO=1 ./Heimdall-CLI.sh
```

Read once at startup and announced, so the flag exists for `--demo` without
letting the mode drift mid-session.

## What is not addressed

- **The GUI indicator is QoL#8.** The issue asks for a GUI header and detail
  views; no GUI exists yet. The mode state and its labels are ready for one —
  `ModeState.to_dict()` serialises for an API.
- **`audit_chain_ok` is `None` when nothing was decided**, not `False`. There was
  no chain to verify, which is a different claim from a verification failure.
- **Demo investigations are not written to the investigations map**, so `explain`
  and `report` do not see them. The scenarios render their own findings instead.
- **No replay scenario is registered.** `ReplaySource` exists (#155) and the
  provenance value is defined, but no sanitised capture is committed to replay.

## Related

- `docs/demo_script.md` — the five-minute walkthrough (#123)
- `docs/ingestion_lifecycle.md` — `ReplaySource` and the source framework (#155)
- `docs/verdicts_and_mitigation.md` — what `degraded-evidence` demonstrates (#158)
