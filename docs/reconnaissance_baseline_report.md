# Phase 0: Baseline Reconnaissance Report

- **Date:** 2026-10-21
- **Branch:** feat/reproducible-evaluation-evidence
- **Commit:** `001e5bd63a65d5414763660b1c7ee95875acf9bf`
- **Worktree State:** Clean

## Environment & Dependency Analysis
- System Python: `Python 3.12.3` at `/usr/bin/python3`.
- Active virtual environment: `.venv/bin/python3` (Python 3.12).
- Legacy virtual environment: `venv` is configured for Python 3.11 with broken pyenv symlinks (`/home/aditya/.pyenv/versions/3.11.9/bin/python`).
- Python 3.12 runtime has `numpy` (2.5.4), `pyyaml` (6.0.3), `jsonschema`, etc. in `.venv`.
- C-extensions built for Python 3.11 in `venv` (such as `pydantic_core` and `sklearn`) cannot be imported directly into Python 3.12.
- Testing runner: `.venv/bin/python3` appending `venv/lib/python3.11/site-packages` with `langsmith` pytest entrypoint disabled enables standard test execution for stdlib-compatible and Python-portable modules.
- Network access: Sandbox prevents outbound network access (no pip downloading or remote git pull).

## Test Baseline
- Non-C-extension tests pass (e.g. `test_schema.py`, `test_consistency.py`, `test_checkpoint_path.py`, `test_log_redaction.py`).
- Total passing in baseline sub-suite: 33 passed, 7 skipped.
- Tests depending on C-extension packages (`pydantic_core`, `sklearn`) report collection errors under Python 3.12 if executed without compatibility shims or Python 3.11 binaries.

## Artifacts & Checkpoints
- Checkpoints present:
  - `models/lstm/lstm_threat_model.keras`
  - `models/cnn/cnn_cicids.pt`, `models/cnn/cnn_cicids_best.pt`
  - `models/antares/antares-350m-q4_k_m.gguf`
- Datasets present:
  - Raw and processed NSL-KDD, CICIDS2017, UNSW-NB15 present under `data/raw` and `data/processed`.
- Workflows directory: `.github/workflows` exists and is completely empty. No CI workflows exist.
- Standalone launcher: `Heimdall-CLI.sh` is present and functional with `--check`, `--no-wazuh`, `--offline`.
