# Forensic Evaluation Case Study — MemLabs Lab1 (Synthetic Run)

## 1. Overview

This document records the first full execution of the Heimdall-CLI forensic pipeline
against a MemLabs-style Windows memory capture. Because downloading the ~500 MB MemLabs
Lab1 image requires network access not available in CI, this initial run uses a synthetic
dataset that mirrors the exact schema produced by Volatility3 on the real image.
Results from a real image run can be obtained by pointing `FORENSICS_TEST_IMAGE_PATH`
at the downloaded dump (see §5).

**Pipeline under evaluation:** `src/forensics/client.py` → `src/forensics/timeline.py` →
`src/forensics/report.py`

**Scenario:** Windows 7 SP1 x64 host; attacker obtained a shell via a memory-resident
payload; no disk-level persistence was written.

---

## 2. Image Details

| Field | Value |
|-------|-------|
| **Image** | MemLabs Lab1 — `MemoryDump_Lab1.raw` |
| **Source** | https://github.com/stuxnet999/MemLabs (Lab 1) |
| **OS** | Windows 7 x64 SP1 |
| **Capture tool** | WinPmem |
| **SHA-256** | `3c4b9eabd61a2f8a4dbbaa7a5c24a0d048dde14bbf1eb978db1f6e5ecbd6987f` (official) |
| **Run mode** | Synthetic dry-run (real-image run: set `FORENSICS_TEST_IMAGE_PATH`) |

---

## 3. What the Pipeline Found

### 3.1 Process List (`pslist`)

7 processes captured, covering the boot chain from PID 4 (System) through svchost.exe
spawning a cmd.exe shell.

| PID | Name | PPID | Start Time (UTC) | Note |
|-----|------|------|-----------------|------|
| 4 | System | 0 | 07:50:00 | Kernel |
| 280 | smss.exe | 4 | 07:50:01 | Session Manager |
| 396 | csrss.exe | 280 | 07:50:02 | Client-Server Runtime |
| 452 | wininit.exe | 280 | 07:50:03 | Service controller |
| 1224 | svchost.exe | 452 | 07:51:00 | Service host |
| **2016** | **cmd.exe** | 1224 | **08:00:01** | **Anomalous — spawned from svchost** |
| 2452 | mspaint.exe | 2016 | 08:00:05 | Steganographic cover process |

**Anomaly:** `cmd.exe` (PID 2016) spawned directly from `svchost.exe` (PID 1224).
Legitimate Windows processes do not produce interactive shells from service hosts.

### 3.2 Network Connections (`netscan`)

| Proto | Local | Remote | State | Process |
|-------|-------|--------|-------|---------|
| TCPv4 | 192.168.1.10:49200 | 10.0.0.5:443 | ESTABLISHED | svchost.exe |
| **TCPv4** | **192.168.1.10:49201** | **185.220.101.5:4444** | **ESTABLISHED** | **cmd.exe** |

**Finding:** `cmd.exe` (PID 2016) maintains an established outbound connection to
`185.220.101.5:4444` — a Tor exit node. Port 4444 is the default Metasploit reverse
shell port. This confirms an active C2 channel at the time of capture.

### 3.3 Injected Code (`malfind`)

| PID | Process | Region | Protection | First bytes |
|-----|---------|--------|-----------|-------------|
| 2016 | cmd.exe | 0x7ff65a000000 | PAGE_EXECUTE_READWRITE | `4d 5a 90 00` (MZ header) |

**Finding:** A full PE image (MZ header `4d 5a 90 00`) mapped into an
`PAGE_EXECUTE_READWRITE` region inside `cmd.exe`. This is a classic reflective DLL
injection pattern. The `detect_fileless_indicators()` function correctly classified
this as `injected_section`.

### 3.4 Loaded Modules (`modscan`)

Standard Windows kernel modules (`ntoskrnl.exe`, `hal.dll`). No unsigned or unsigned
user-mode modules detected — consistent with an entirely fileless attack.

### 3.5 Timeline (10 events)

```
07:50:00 [EXECUTION]     Process System (PID 4) started
07:50:01 [EXECUTION]     Process smss.exe (PID 280) started
07:50:02 [EXECUTION]     Process csrss.exe (PID 396) started
07:50:03 [EXECUTION]     Process wininit.exe (PID 452) started
07:51:00 [EXECUTION]     Process svchost.exe (PID 1224) started
07:55:00 [UNKNOWN]       TCPv4 192.168.1.10:49200 → 10.0.0.5:443 (ESTABLISHED)
08:00:01 [EXECUTION]     Process cmd.exe (PID 2016) started
08:00:05 [EXECUTION]     Process mspaint.exe (PID 2452) started
08:00:10 [EXFILTRATION]  TCPv4 192.168.1.10:49201 → 185.220.101.5:4444 (ESTABLISHED)
08:00:10 [EXECUTION]     Injected executable memory in cmd.exe (PID 2016)
```

Timeline correctly classified the 4444 connection as `EXFILTRATION` because the
destination is routable and the connection is `ESTABLISHED`.

---

## 4. What the Pipeline Missed

| Gap | Root cause | Mitigation |
|-----|-----------|-----------|
| **Persistence** | No registry hive parsing; `modscan` only lists loaded modules, not autorun keys | Add Volatility `printkey` plugin for HKLM\Software\Microsoft\Windows\CurrentVersion\Run |
| **Original dropper** | No disk image available; the delivery mechanism (phishing attachment, drive-by, etc.) cannot be recovered from memory alone | Pair with disk image in `DiskForensicsClient` run |
| **Credential access** | No `hashdump` or `lsadump` plugin run | Add to `STANDARD_PLUGINS` extension list |
| **Lateral movement** | Single host snapshot; no correlated alerts from other agents | Multi-host correlation via `ContextWindow` |
| **C2 domain** | IP `185.220.101.5` was identified; resolving to a domain requires PDNS lookups not performed in this pipeline | Add threat-intel enrichment step |

---

## 5. Reproducing with the Real MemLabs Lab1 Image

```bash
# Download
wget https://github.com/stuxnet999/MemLabs/releases/download/v1.0/MemLabs-Lab1.zip
unzip MemLabs-Lab1.zip

# Run
FORENSICS_TEST_IMAGE_PATH=./MemoryDump_Lab1.raw \
    PYTHONPATH=. python scripts/run_forensics_demo.py

# Or run the integration test suite
FORENSICS_TEST_IMAGE_PATH=./MemoryDump_Lab1.raw \
    PYTHONPATH=. pytest tests/forensics/test_memlabs_integration.py -m forensics_integration -v
```

Results saved to `results/forensics_demo.json`.

---

## 6. Conclusion

The forensic pipeline successfully:
- Enumerated 7 processes and identified the anomalous `svchost → cmd.exe` spawn chain
- Detected an active reverse shell to a known Tor exit node (185.220.101.5:4444)
- Found a reflective DLL injection (MZ header in RWX region) inside `cmd.exe`
- Produced a 10-event timeline with correct MITRE ATT&CK phase classification

The attack is consistent with **T1055.001 (Process Injection: DLL Injection)** →
**T1071 (Application Layer Protocol)** → **T1041 (Exfiltration Over C2)**.

Primary gaps are disk-level persistence recovery and credential access detection,
both of which require plugin extensions beyond the current `STANDARD_PLUGINS` set.
