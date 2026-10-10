# Forensics in the investigation pipeline

Forensic analysis is part of the normal investigation graph, not a separate
tool you run by hand. Supply a memory or disk image to an investigation and the
`forensics` node analyses it, attaches the findings to the investigation state,
and the `report` node folds them into the timeline and the final report.

Supply nothing and the node records an explicit skip with its reason. A missing
image is never an error.

---

## 1. Running a forensic investigation

From the agent REPL (`python -m agent`):

```text
heimdall> investigate <alert_id> --memory /evidence/lab-memory.raw
heimdall> investigate <alert_id> --disk   /evidence/lab-disk.E01
heimdall> investigate <alert_id> --memory /evidence/mem.raw --disk /evidence/disk.E01
```

`--memory` also accepts `--mem` / `--memory-image`; `--disk` also accepts
`--disk-image`. Paths are checked before the graph starts, so a typo is
reported immediately rather than after detection and triage have already run.

Disk images may be `.E01`, `.raw`, `.dd` or `.img`. Memory images are passed
straight to Volatility 3.

Standalone disk analysis remains available and is unchanged:

```bash
python -m disk_forensics analyze evidence.E01 --output result.json
```

---

## 2. What runs

| Stage | Component | Output |
|---|---|---|
| Memory | `src/forensics/client.py::ForensicsClient` | `pslist`, `netscan`, `malfind`, `modscan` via Volatility 3's JSON renderer |
| Disk | `src/forensics/disk.py::DiskForensicsClient` | Filesystem, registry and artifact parsing through pytsk3 + libewf |
| Timeline | `src/forensics/timeline.py` | Merges memory, disk and alert events into one ATT&CK-phase-labelled chronology |
| Report | `src/forensics/report.py::ReportGenerator` | Final `ForensicReport`, including the timeline |

Findings land on `InvestigationState.forensics` and flow into
`InvestigationState.report`.

### Degradation rules

| Situation | Behaviour |
|---|---|
| No image supplied | `forensics` node **skipped**: `no memory or disk image supplied` |
| Image supplied, no client configured | **skipped**, with the reason named |
| Memory image unreadable, disk image fine | Disk evidence is kept; the memory failure is recorded. One bad image never costs you the other. |
| Volatility binary missing | **skipped**: `Volatility executable not found: <name>` |
| Image path does not exist | Rejected by the CLI before the graph runs |

---

## 3. Dependencies

All forensic dependencies are declared in `requirements.txt` and install with
the rest of the project:

| Package | Purpose |
|---|---|
| `volatility3==2.28.0` | Memory image analysis. Installs a `vol` entry point. |
| `libewf-python==20240506` | EnCase `.E01` container access |
| `pytsk3==20260715` | Filesystem parsing (The Sleuth Kit bindings) |
| `regipy`, `LnkParse3` | Registry hive and LNK artifact parsing |

```bash
pip install -r requirements.txt
# or, for the native pieces specifically:
./setup_env.sh
```

`pytsk3` and `libewf-python` are native extensions. On a system where they
cannot be built or installed, disk forensics degrades to an explicit skip and
memory forensics continues to work — the investigation does not fail.

### Locating the Volatility binary

`VOLATILITY3_BIN` (default `vol`) names the executable. The agent resolves it
in this order:

1. An absolute path is used as given.
2. A name found on `PATH`.
3. The same name next to the running interpreter (`sys.executable`'s directory).

Step 3 matters because `pip install volatility3` puts `vol` in the
environment's `bin/`, which is on `PATH` for an *activated* virtualenv but not
when the interpreter is invoked by absolute path (`.venv/bin/python -m agent`)
or launched by a service manager. Without it, memory forensics failed with a
bare `FileNotFoundError` at the moment an analyst supplied an image.

### Containers

The repository no longer ships a Dockerfile or Compose file — commit
`70f0e72` removed `Dockerfile`, `Dockerfile.inference`, `docker-compose.yml`
and the override files. The forensic requirements are recorded here so any
future image can satisfy them:

- Install from `requirements.txt`, which already includes `volatility3`,
  `libewf-python` and `pytsk3`. The gap described in issue #106 — forensic
  dependencies missing from the image — is closed at the dependency
  declaration; what remains is for an image to exist that installs them.
- `pytsk3` and `libewf-python` build native extensions, so a build stage needs
  a C/C++ toolchain and Python headers (`build-essential`, `python3-dev` on
  Debian/Ubuntu) unless wheels are available for the target platform.
- Evidence must be mounted read-only into the container at the path given to
  `--memory` / `--disk`; `FORENSIC_EVIDENCE_DIR` (default `./evidence`) is the
  conventional location.

---

## 4. Validation artifacts

```bash
python scripts/run_forensics_demo.py --dry-run
```

Runs the pipeline against MemLabs-style synthetic data: identifies anomalies
such as `cmd.exe` spawned from `svchost.exe`, flags injected memory regions and
active C2 connections, and builds an ATT&CK-phase-labelled timeline. The
written case study is [`results/forensics_case_study.md`](../results/forensics_case_study.md).

Integration tests:

```bash
python -m pytest tests/orchestration/test_forensics_pipeline.py tests/forensics -q
```

`tests/orchestration/test_forensics_pipeline.py` drives the **real**
`ForensicsClient` — its actual subprocess invocation, argument construction and
JSON parsing — against a stub `vol` executable, so the memory-image workflow is
covered end to end without shipping a multi-gigabyte dump. Tests needing a real
image (`tests/forensics/test_memlabs_integration.py`) are opt-in via
`FORENSICS_TEST_IMAGE_PATH`.

---

## 5. Scope of claims

The forensic pipeline is **wired and exercised**, on synthetic data and on
stubbed Volatility output. It has not been validated against a corpus of real
acquired images in this repository. Plugin coverage is the four listed above,
not Volatility's full catalogue, and memory analysis targets Windows profiles.

Treat the demo and case study as evidence that the pipeline runs end to end and
produces the documented artifacts — not as a measurement of detection quality
on real-world evidence.
