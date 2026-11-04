# MITRE ATT&CK Mapping

> Implements issue #120 (TG#5).

Heimdall maps detections to ATT&CK so an incident can be read as an attack narrative rather than a list of model scores. Every mapping states **how it was reached**, because a technique ID on its own doesn't say whether the system knows it or guessed it.

## Basis — the important field

| Basis | Means | Grounded? |
|---|---|---|
| `dataset_class` | Curated CICIDS2017 / NSL-KDD attack class | ✅ |
| `siem_tagged` | Wazuh tagged the alert with ATT&CK itself | ✅ |
| `rule_group` | Fallback from a Wazuh rule group | ✅ |
| `model_cited` | The LLM cited it, and it passed validation | ❌ |
| `not_applicable` | Benign — no technique applies | — |
| `unmappable` | Something detected, but not attributable | — |

The last two are deliberately distinct. An analyst reading "no techniques" deserves to know whether that means *nothing happened* or *we could not tell*.

## An honest limitation up front

**The shipped checkpoints are binary.** The CNN emits `attack`/`benign`; the LSTM emits `anomaly`/`benign` — the `label_balance` in both dataset manifests is `{0, 1}`, despite the README's "14 attack categories".

"This flow is anomalous" does not identify a technique. So those classes resolve to `unmappable` with a stated reason rather than a guessed technique:

```
map_detector_class("cnn_cicids2017", "attack")
→ 'attack' is a binary verdict, not an attack class; identifying a
  technique needs a multiclass model or a labelled dataset replay
```

The curated tables below are still live and exercised — they resolve whenever a class name is available, which today means a labelled dataset replay, and would mean a multiclass checkpoint if one is trained. **If a judge asks how a binary detector produces `T1110`, the answer is that it doesn't, and the system says so.**

## CICIDS2017

| Class | Tactic | Techniques | Reasoning |
|---|---|---|---|
| `DDoS` | TA0040 Impact | T1498, T1498.001 | Distributed volumetric flood |
| `DoS Hulk` / `GoldenEye` / `Slowloris` / `SlowHTTPTest` | TA0040 | T1499, T1499.002 | Single-source service exhaustion |
| `PortScan` | TA0007 Discovery | T1046, T1595.001 | Service and IP-block enumeration |
| `FTP-Patator` | TA0006 Credential Access | T1110, T1110.001 | Password guessing against FTP |
| `SSH-Patator` | TA0006 | T1110, T1110.001, T1021.004 | Password guessing against SSH |
| `Bot` | TA0011 C2 | T1071, T1071.001 | Beaconing over web protocols |
| `Infiltration` | TA0001, TA0002 | T1203, T1189 | Client-side exploitation |
| `Heartbleed` | TA0006 | T1190 | Memory disclosure via a public-facing service |
| `Web Attack – Brute Force` | TA0006 | T1110, T1110.001 | Credential guessing over HTTP |
| `Web Attack – XSS` | TA0001 | T1189, T1059.007 | Browser-executed script |
| `Web Attack – SQL Injection` | TA0001 | T1190 | Application-layer exploitation |

## NSL-KDD

Grouped by the dataset's own four categories; per-family rows are the useful granularity.

**DoS → TA0040 Impact**: `neptune`, `smurf`, `udpstorm` → T1498 (network flood); `back`, `teardrop`, `pod`, `land`, `apache2`, `processtable`, `mailbomb` → T1499 (endpoint DoS).

**Probe → TA0007 Discovery**: `satan`, `portsweep`, `nmap`, `mscan`, `saint` → T1046; `ipsweep` → T1018, T1595.001.

**R2L (remote to local)**: `guess_passwd`, `snmpguess`, `xlock` → TA0006 / T1110. `ftp_write`, `warezmaster`, `warezclient` → TA0001 / T1133. `imap`, `phf`, `sendmail`, `named` → TA0001 / T1190. `multihop`, `worm` → TA0008 lateral movement. `spy`, `xsnoop` → TA0009 / T1005. `httptunnel` → TA0011 / T1071.

**U2R (user to root) → TA0004 Privilege Escalation**: `buffer_overflow`, `loadmodule`, `xterm`, `ps` → T1068; `perl` → T1059; `rootkit` → TA0005 / T1070.

## Wazuh rule-group fallback

Most Wazuh rules carry no `mitre` block. When an alert has no tags, rule groups are the next best structured signal:

| Group | Tactic | Technique |
|---|---|---|
| `authentication_failed`, `authentication_failures`, `invalid_login`, `brute_force` | TA0006 | T1110 |
| `authentication_success` | TA0001 | T1078 |
| `recon`, `web_scan` | TA0007 | T1046 / T1595 |
| `sql_injection`, `web_appsec`, `attack` | TA0001 | T1190 |
| `rootcheck`, `rootkit`, `policy_violation` | TA0005 | T1070 / T1562 |
| `virus`, `malware` | TA0002 | T1203 |
| `privilege_escalation` | TA0004 | T1068 |
| `syscheck` | TA0003 | T1543 |
| `exfiltration` | TA0010 | T1041 |

## Validating what the model cites

The triage model is asked to cite technique IDs. It will invent some, and the convincing fabrications look like `T1021.999` — well-formed, with a real parent.

Validation is therefore **exact match** against `KNOWN_TECHNIQUES`:

```python
validate_techniques(["T1110.001", "T1021.999", "T9999", "nonsense"])
→ (["T1110.001"], ["T1021.999", "T9999", "nonsense"])
```

An earlier version accepted any sub-technique whose parent was known. That sounds generous and defeats the whole check — it waves through the most convincing fakes while catching only the clumsy ones.

**The trade-off:** a genuine sub-technique missing from the curated set is rejected. That is the safer direction for a security tool — a real ID dropped is a gap in a report; a fabricated one kept is a false finding an analyst may act on. The fix is a one-line addition to `KNOWN_TECHNIQUES`.

`KNOWN_TECHNIQUES` is a **curated subset of ATT&CK Enterprise**, not a complete copy. `is_known_technique` answers "is this one of the techniques this system knows", not "does ATT&CK have this technique".

### The guard

`_prune_invalid_techniques` removes rejected IDs from the triage result and sets `needs_review`. Rejected IDs are moved to `mitre.rejected_techniques` rather than deleted — a model fabricating ATT&CK references is a measurable hallucination signal, and dropping it silently would hide it. If *every* cited ID fails, the basis becomes `unmappable`.

## Kill-chain ordering

`sort_tactics` orders by the ATT&CK kill chain, not by when detectors fired, so an incident reads as a narrative:

```
1. TA0001  Initial Access
2. TA0006  Credential Access
3. TA0040  Impact
```

`ForensicReport.kill_chain()` renders this for the report and the REPL.

## ATT&CK Navigator export

```bash
.venv/bin/python scripts/export_attack_navigator.py --demo
.venv/bin/python scripts/export_attack_navigator.py --alert demo-03-exfil-staging
```

Opens at [mitre-attack.github.io/attack-navigator](https://mitre-attack.github.io/attack-navigator/) → *Open Existing Layer*. Techniques are scored by **how they were established**, not severity:

| Score | Colour | Meaning |
|---|---|---|
| 3 | red | grounded (dataset class or SIEM tag) |
| 2 | yellow | rule-group fallback |
| 1 | green | model-cited, validated |

Keeping those apart matters: a reviewer looking at coverage should see which squares are lit by evidence and which by a language model's say-so. A technique seen more than once keeps its strongest basis.

## Tests

`tests/test_mitre_mapping.py` — 57 tests. Beyond the lookups, these assert that every mapped class has both a tactic *and* a technique, that every technique the tables reference passes the validator (a mapping citing an ID the guard would reject is a bug), that every referenced tactic is real, and that the guard strips fabricated IDs while keeping them as a signal.
