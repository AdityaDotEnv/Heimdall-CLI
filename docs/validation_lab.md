# Controlled live-telemetry validation lab

*Issue #156 (QoL#5). Code: `src/lab/`, `scripts/run_validation_lab.py`. Tests:
`tests/lab/`.*

The challenge asks for end-to-end validation against telemetry a controlled
security exercise produced — not against generated fixtures. This document is
the architecture and setup guide for that lab, alongside the harness that runs
today against replayed and synthetic telemetry.

## What is built, and what needs you

| Part | Status |
|---|---|
| Recording schema, per-exercise, with origin and diagnosis | **built** (`src/lab/records.py`) |
| Exercise checklist mapping behaviours to ATT&CK and expected layers | **built** (`src/lab/exercises.py`) |
| Harness: telemetry → ingestion → detection → recorded outcome | **built** (`src/lab/harness.py`) |
| Miss diagnosis (visibility / mapping / logic / threshold / model) | **built** |
| Replay path for sanitised captures | **built** |
| Results manifest, synthetic and replay | **built** (`scripts/run_validation_lab.py`) |
| **A live lab producing genuine endpoint/network telemetry** | **needs real hosts — see below** |

**The last row is not done, and this process cannot do it.** Standing up VMs,
enrolling an agent and generating genuine adversary telemetry needs real hosts.
The harness is ready for that telemetry — a live capture is just a file to the
reader — but the lab itself has to be built by an operator. The report
`scripts/run_validation_lab.py` writes says so in its first paragraph, and
`--require-genuine` makes the tooling exit non-zero rather than pass a synthetic
run off as end-to-end validation.

## What runs today, without a lab

```bash
.venv/bin/python scripts/run_validation_lab.py              # synthetic
.venv/bin/python scripts/run_validation_lab.py --replay captures.json
```

- **Synthetic** drives each exercise's generated telemetry through the real
  ingestion and detection path. It validates the harness, the diagnosis and the
  manifest. It establishes nothing about real telemetry, and the manifest's
  `validates_end_to_end` is `False`.
- **Replay** pushes sanitised captures from real exercises through the
  production `AlertFileReader`. Real-shaped telemetry, production ingestion
  path, historical rather than live.

## Lab architecture

```
┌────────────────┐        ┌──────────────────┐        ┌───────────────────┐
│  attacker VM   │        │   target VM      │        │  Wazuh manager    │
│                │──────▶ │  Wazuh agent     │──────▶ │  (or alerts.json  │
│  Atomic Red    │  the   │  auditd / sysmon │ alerts │   tail)           │
│  Team / CALDERA│ exploit│  sshd, app logs  │        └─────────┬─────────┘
└────────────────┘        └──────────────────┘                  │
         │                                                       ▼
         │  isolated lab network only            ┌───────────────────────────┐
         ▼                                        │  Heimdall                 │
┌────────────────┐                                │  ingestion → detection →  │
│ Zeek / tshark  │────────── network metadata ───▶│  investigation → response │
│ (capture only) │                                └───────────────────────────┘
```

Every component is confined to an isolated lab network. Nothing in this exercise
touches a production system or a public network — an acceptance criterion, and a
precondition for running adversary tooling at all.

### Hosts

- **Target VM** — Linux, with a Wazuh agent enrolled, `auditd` (or sysmon-for-linux)
  logging process creation, and `sshd` logging to `auth.log`. This is the host
  the telemetry comes from.
- **Attacker VM** — separate, on the same isolated network, running the exercise
  tooling. Never the same host as the target.
- **Wazuh manager** — receives agent telemetry and writes `alerts.json`, which
  Heimdall tails through its normal ingestion path. A manager is not strictly
  required: Heimdall can tail a Wazuh-format `alerts.json` directly.
- **Network visibility (optional)** — Zeek or tshark on the lab network. These
  are capture-and-inspection tools, not the detection engine and not an attack
  generator; the issue is explicit about that and so is the exercise catalogue.

### Generating the adversary behaviour

The exercises are **run with external, audited frameworks**, not with anything
in this repository:

- **Atomic Red Team** — per-technique atomic tests, invoked on the attacker or
  target host. Each exercise in `src/lab/exercises.py` names the technique id.
- **MITRE CALDERA** — for controlled multi-step adversary emulation.

This repository deliberately contains no attack payloads. `src/lab/exercises.py`
is a checklist that references these tools by test identifier and records what
telemetry each should produce and which detection layer should notice it; it
does not reproduce or execute the behaviour. A test asserts no exercise embeds a
runnable command.

## The exercises

Six attack exercises and two benign controls, each mapped to an ATT&CK technique
and an external test to run:

| Exercise | ATT&CK | Produces | Should fire |
|---|---|---|---|
| ssh-brute-force | T1110.001 | `auth.log` | Wazuh rule, correlation |
| valid-account-login-after-failures | T1078 | `auth.log` | Wazuh rule, correlation |
| sudo-privilege-escalation | T1548.003 | `auth.log`, `auditd` | Wazuh rule |
| suspicious-process-execution | T1059 | `auditd`, sysmon | Wazuh rule, ML |
| network-service-discovery | T1046 | firewall, Zeek | Wazuh rule |
| dns-exfiltration | T1048.001 | DNS logs, Zeek | Wazuh rule, correlation |
| benign-admin-login *(control)* | — | `auth.log` | **nothing** |
| benign-backup-job *(control)* | — | `auditd` | **nothing** |

The controls are the point: a lab that only fires attacks cannot tell you
whether normal activity is mistaken for one.

## Recording a run

Each exercise records everything the issue enumerates — simulation name, ATT&CK
technique, start/end, source host, telemetry generated, events ingested, alert
count, detection outcome, latency, investigation result, recommended response,
false positives and misses — plus a **diagnosis** when nothing fired.

### Diagnosis is the point

The issue is firm that a failing model must be diagnosed rather than retrained
into passing. When an exercise is missed, the harness walks the pipeline stages
in order and names the first that explains it:

1. **telemetry visibility** — nothing reached the pipeline; the host did not log
   it or the agent did not forward it. The model is not involved.
2. **feature mapping** — events arrived but the alert schema does not populate
   the detector's features.
3. **detection logic** — events arrived, nothing covers the behaviour.
4. **threshold** — covered and scored, but below the configured threshold.
   *Re-calibrate against labelled data; do not move the threshold to pass.*
5. **model performance** — everything upstream is fine and the model still
   missed it. A genuine gap, for training data, not scenario tuning.

The order matters because a visibility gap upstream makes everything downstream
look broken. A miss diagnosed as "visibility" points at agent configuration, not
at the model — which is usually the real fix, and the one a bare "missed"
obscures.

## Results

`results/validation_lab.{json,md}`. The Markdown leads with whether the run
validated against genuine telemetry (it does not, for a synthetic or replay
run), then the per-exercise table, the diagnosed failures, which layers fired,
and the run's stated limitations.

## What is not addressed

- **The live lab is not stood up here.** Everything above the last table row
  runs; the genuine-telemetry row needs VMs this process cannot provision. This
  is the one acceptance criterion left open, and it is left open honestly rather
  than papered over with synthetic data relabelled as real.
- **No capture is committed.** Replay works, but shipping a sanitised capture of
  real telemetry is a data-handling decision for the lab's owner, not something
  to commit speculatively.
- **Splunk is not integrated.** The issue mentions it as an optional secondary
  search platform; it is out of scope here and nothing depends on it.
- **The synthetic scenarios are loud.** They validate the harness, and their
  detection rates reflect the generator's loudness rather than field
  performance — stated in every synthetic manifest.

## Related

- `docs/ingestion_lifecycle.md` — the ingestion path a live capture flows through (#155)
- `docs/demo_mode.md` — `ReplaySource` and provenance labelling (#152)
- `docs/baseline.md` — the generated scenarios the synthetic path reuses (#119)
