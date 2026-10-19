# Forensic Execution Path — Validation Guide

*Heimdall-CLI · updated October 2026*

---

## Evidence Validation Tiers

Every forensic evaluation, report, and test in Heimdall-CLI carries one of three
evidence tier labels.  The label travels with the data from plugin output to final
report JSON so no-one can mistake a synthetic test fixture for a real investigation.

| Tier | Value | Meaning |
|------|-------|---------|
| Synthetic schema | `synthetic-schema` | Records generated to match the expected shape of tool output. Used for fast CI regression tests. No real tool or image is required. |
| Fixture — real output | `fixture-real-output` | Captured output from an actual Volatility3 run, committed as a fixture file. The original image is not required to replay the test, but the raw output, tool version, and command line are recorded. |
| Real image | `real-image` | Analysis performed live against an actual forensic image. The image path, SHA-256 hash, tool version, and command are recorded alongside the results. |

**Rule**: synthetic output must never be labelled `real-image`.  The `evidence_tier`
field is mandatory in every `ForensicReport` and every `FindingProvenance` record.

---

## Supported Image Formats

Volatility3 determines the image format automatically from the image content and
symbol data.  Heimdall-CLI passes the image path through to Volatility unchanged.

| Format | Extension | Notes |
|--------|-----------|-------|
| Raw/dd | `.raw` `.dd` `.img` `.mem` | Most acquisition tools produce this by default |
| LiME | `.lime` | Linux Memory Extractor output |
| Crash dump | `.dmp` `.DMP` | Windows full / kernel memory dumps |
| Hibernation | `hiberfil.sys` | Windows hibernate files (partial support) |
| VMware snapshot | `.vmem` + `.vmss` | Virtual machine memory |

> **Platform requirement**: Volatility3 must be able to find a matching symbol
> table (ISF file or downloaded PDB) for the target operating system.  Without
> symbols, most plugins will fail with `exit 1` and a
> `ForensicStatusCode.MISSING_SYMBOLS` status.

---

## External Dependencies

### Required

| Dependency | Purpose | Installation |
|-----------|---------|-------------|
| `volatility3` | Memory image analysis | `pip install volatility3` |
| Python ≥ 3.11 | Runtime | System package or pyenv |

### Optional — Memory forensics

| Dependency | Purpose | Installation |
|-----------|---------|-------------|
| Volatility3 symbol packs | OS-specific structure definitions | See [Volatility3 symbol tables](https://github.com/volatilityfoundation/volatility3/releases) |

### Optional — Disk forensics

| Dependency | Purpose | Installation |
|-----------|---------|-------------|
| `pytsk3` | The Sleuth Kit Python bindings | `pip install pytsk3` |
| `pyewf` | EnCase EWF image support | `apt install libewf-dev && pip install libewf-python` |

> **Note**: `pytsk3` and `pyewf` are native C extensions.  They require system
> build tools and the corresponding native libraries.  They are not available on
> Windows via pip.  All disk forensics tests are skipped when these packages are
> absent; the rest of the pipeline continues normally.

---

## Platform Requirements and Known Limitations

### Linux / WSL (fully supported)

- Full memory and disk forensics pipeline.
- All integration tests run, including those requiring a real `vol` binary.
- Continuous ingestion and the full agent loop tested.

### macOS (partial support)

- Memory forensics works if Volatility3 is installed.
- Disk forensics (`pytsk3`) may require manual compilation of TSK.
- Native extensions untested on Apple Silicon.

### Windows (limited)

- Memory forensics via Volatility3 works under WSL.
- Disk forensics (`pytsk3`, `pyewf`) **not supported** on native Windows pip.
- The `fake_vol.py` integration tests run on Windows if Python is available.

### Known Limitations

1. **Symbol resolution**: Volatility3 must download PDB files from Microsoft's
   symbol server on first use.  Offline environments require a pre-populated
   symbol cache at `~/.cache/volatility3/` or `VOLATILITY3_SYMBOL_PATH`.

2. **Large images**: Images > 8 GiB may exhaust available RAM during plugin
   execution.  The default timeout is 5 minutes (`VOLATILITY_TIMEOUT_SECONDS`).
   Adjust via the `ForensicsClient` constructor.

3. **Cross-platform paths**: Image paths with spaces or non-ASCII characters are
   passed as discrete list elements to `subprocess.run` (never via shell string
   expansion), so they are handled safely on all platforms.

4. **Empty plugin output**: An empty JSON array (`[]`) from a plugin is returned
   as an empty list and never raises an error.  The caller is responsible for
   deciding whether empty output is expected (e.g. no malfind hits) or suspicious
   (e.g. no pslist rows from a Windows image).

5. **Partial failures**: One failing plugin does not discard results from the
   others.  `ForensicsAgent.run()` returns `(evidence, problems)` where `problems`
   is a list of structured error messages.  The agent never raises; the caller
   checks `problems`.

---

## Running the Test Suite

### Fast CI tests (no real image required)

```bash
pytest tests/forensics/ -v
```

This runs the `synthetic-schema` and fixture-based tests:

- `test_client.py` — ForensicsClient unit tests
- `test_failure_matrix.py` — 10 structured failure scenarios  
- `test_ground_truth.py` — parser ground-truth and evidence tier enforcement
- `test_launcher_integration.py` — fake-vol integration tests (Phase 2)
- `test_memlabs_integration.py` — offline mock tests
- `test_report.py` — ReportGenerator unit and E2E tests
- `test_timeline.py` — timeline reconstruction unit tests

### Real-image integration tests (Phase 4 — currently PENDING)

```bash
FORENSICS_TEST_IMAGE_PATH=/path/to/image.raw pytest tests/forensics/ -v -m forensics_integration
```

Real-image tests are marked `forensics_integration` and skipped when
`FORENSICS_TEST_IMAGE_PATH` is not set or the file does not exist.

---

## Real-Image Validation Procedure (Phase 4)

> **Status: PENDING** — No appropriately licensed public memory image is
> available in the current CI environment.

When a Linux or WSL environment with Volatility3 is available, follow this
procedure to produce `fixture-real-output` evidence:

### 1. Obtain a public challenge image

Recommended sources (check licensing before committing fixtures):

- **MemLabs** — https://github.com/stuxnet999/MemLabs (MIT-licensed challenges)
- **Volatility3 sample images** — see project documentation
- **CyberDefenders** forensic labs (check per-challenge terms)

### 2. Record the image provenance

```bash
sha256sum /path/to/image.raw > image_sha256.txt
vol --version
uname -a
```

Commit `image_sha256.txt` and record the Volatility3 version in
`tests/forensics/fixtures/FIXTURES_METADATA.json`.

### 3. Run plugins and save output

```bash
IMAGE=/path/to/image.raw
OUT=tests/forensics/fixtures/real/

mkdir -p $OUT
vol -q -f "$IMAGE" -r json windows.pslist.PsList > $OUT/pslist.json
vol -q -f "$IMAGE" -r json windows.netscan.NetScan > $OUT/netscan.json
vol -q -f "$IMAGE" -r json windows.malware.malfind.Malfind > $OUT/malfind.json
vol -q -f "$IMAGE" -r json windows.modscan.ModScan > $OUT/modscan.json
```

Record exact commands including any flags.

### 4. Update metadata

Update `FIXTURES_METADATA.json`:

```json
{
  "evidence_tier": "fixture-real-output",
  "volatility3_version": "2.x.y",
  "image_source": "MemLabs Challenge 1",
  "image_hash": "<sha256>",
  "operating_system": "Linux 5.15 (test host)",
  ...
}
```

### 5. Run the tests against real fixtures

Point the integration tests at the real fixtures:

```bash
FORENSICS_TEST_IMAGE_PATH=/path/to/image.raw \
  pytest tests/forensics/ -v -m forensics_integration
```

---

## Failure Status Codes

The `ForensicStatusCode` enum in `src/forensics/evidence.py` maps every failure
mode to a structured code.  No forensic operation should ever silently produce
empty output on failure.

| Code | Trigger | Notes |
|------|---------|-------|
| `success` | Normal completion | `is_success` is True |
| `missing_executable` | `vol` not found on PATH or at configured path | Check `volatility3_bin` in settings |
| `unsupported_image_format` | Volatility cannot determine image type | Check image file and symbol availability |
| `corrupt_image` | Image header invalid or file truncated | Verify acquisition |
| `permission_denied` | Cannot read image file | Check file permissions and user context |
| `plugin_timeout` | Plugin exceeded `VOLATILITY_TIMEOUT_SECONDS` | Increase timeout or use a smaller image |
| `nonzero_exit` | Volatility exited with a non-zero code | Check `stderr` field for details |
| `empty_output` | Not raised — `[]` is returned | Caller decides whether empty is expected |
| `malformed_json` | Volatility emitted non-JSON | May indicate a symbol or crash |
| `partial_plugin_failure` | One plugin failed; others succeeded | Check `problems` list from `ForensicsAgent.run()` |
| `missing_symbols` | ISF / PDB file not found | Populate symbol cache before running |
| `missing_dependency` | Native library (`pytsk3`, `pyewf`) absent | Install and retry |

---

## Evidence Provenance Model

Every finding in a `ForensicReport` can carry a `FindingProvenance` record
(see `src/forensics/evidence.py`).

```python
FindingProvenance(
    finding_id="vol-malfind-row-0",
    source_artifact="/evidence/lab.raw",
    source_artifact_hash="sha256:abc...",
    plugin_name="windows.malware.malfind.Malfind",
    plugin_version="2.7.0",
    raw_output_reference="fixtures/malfind.json",
    row_index=0,
    processing_steps=["flatten_rows", "parse_malfind", "detect_fileless_indicators"],
    evidence_tier=EvidenceTier.FIXTURE_REAL_OUTPUT,
    confidence_class=ConfidenceClass.OBSERVED,   # or INFERRED
)
```

### Confidence classes

| Class | Meaning | Example |
|-------|---------|---------|
| `observed` | Direct, uninterpreted tool output | malfind reporting an XRW memory region |
| `inferred` | Heuristic applied to tool output | Labelling that region as "injected PE" |

Reports distinguish observed evidence from inferred findings so analysts know
what they can rely on without reading the source code.

---

## Unsupported Claims

The following claims are **not** supported and must not appear in documentation
or reports:

- ❌ Cross-platform disk forensics — `pytsk3` is not supported on Windows.
- ❌ Authenticated signature verification — `windows.modscan.ModScan` does not
  verify Authenticode; signature columns must be provided by an external enricher.
- ❌ Guaranteed memory completeness — a hibernation file or crash dump may not
  contain all process memory at acquisition time.
- ❌ Attribution certainty — every heuristic finding is `inferred`, not `observed`.
  Treat every match as a lead, not a conclusion.
