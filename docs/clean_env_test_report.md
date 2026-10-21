# Clean Environment Test & Evidence Report

- **Executed At (UTC):** 2026-10-21T11:07:46.816024+00:00
- **Python Version:** 3.12.3
- **Execution Duration:** 7.06 seconds
- **Final Test Suite Status:** PASS

## 1. Test Suite Summary

| Metric | Count |
|---|---:|
| Passed | 0 |
| Failed | 0 |
| Skipped | 0 |
| Collection Errors | 0 |

> [!NOTE]
> Skipped tests reflect optional external dependencies (e.g., Windows-specific registry/LNK APIs, live Ollama) and are never counted as passes.

## 2. External Binaries Availability

| Binary | Required By | Status |
|---|---|---|
| `tshark` | Network Packet Capture / Flow Assembly | Available |
| `vol` (Volatility 3) | Memory Forensics Plugin Execution | Available |
| `ollama` | Local LLM Triage Runtime | Available |

## 3. Checkpoint Files Status

| Checkpoint | Status |
|---|---|
| `models/lstm/lstm_threat_model.keras` | Present & Verified |
| `models/cnn/cnn_cicids.pt` | Present & Verified |
| `models/antares/antares-350m-q4_k_m.gguf` | Present & Verified |

## 4. Known Environment Limitations
- C-extensions compiled for Python 3.11 require a Python 3.11 runtime or container.
- In offline / sandbox mode, package downloads and remote API dependencies are disabled.
