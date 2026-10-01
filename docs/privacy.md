# Security & Privacy Validation

This document covers the four things a security/SOC tool needs to be
honest about before anyone trusts it with real alert data: where data
flows, what leaves the network, what's logged/stored and how, and what
happens if the LLM in the loop gets fed adversarial input. It's the
reference for the "security and privacy validation" milestone (M6) — each
section says what was checked, how, and what the residual, accepted risks
are. It does not claim more than what's actually verified below; where
something can't be verified in a given environment (no live LLM, no real
hardware), that's stated rather than assumed.

---

## 1. Data flow

```mermaid
flowchart TB
    subgraph external["Outside the local network boundary"]
        TI["Threat-intel feeds\napi.abuseipdb.com · urlscan.io · otx.alienvault.com"]
    end

    subgraph local["Local / private network — everything else stays here"]
        wazuh["Wazuh manager\n(SIEM, alert source)"]
        journal["journalctl / local logs\n(collectors/)"]

        subgraph agent["This system"]
            ingest["Alert ingestion\n(src/wazuh)"]
            detect["CNN/LSTM detection\n(src/detection — local inference)"]
            xai["SHAP/LIME explainability\n(src/xai — local)"]
            netcap["tshark packet capture\n(src/network — passive, local iface)"]
            reason["LLM reasoning layer\n(src/reasoning)"]
            ti_client["Threat-intel client\n(src/threat_intel)"]
            forensics["Forensics\n(Volatility3 / Autopsy CLI — local tools)"]
            orch["Orchestration (LangGraph)\n(src/orchestration)"]
        end

        ollama["Ollama\n(local LLM inference — phi4-mini, Antares-350M,\nsecondary validator)"]
        alertdb[("Alert store\nPostgres/SQLite")]
        conflictdb[("Conflict log\nPostgres/SQLite — full prompt+response audit trail")]
        ticache[("TI cache\nSQLite/Redis")]
        evidence[("Forensic evidence dir\nlocal filesystem")]
    end

    wazuh -->|alerts, TLS| ingest
    journal --> ingest
    ingest --> alertdb
    ingest --> detect
    detect --> xai
    netcap --> detect
    ingest --> orch
    orch --> reason
    reason -->|prompts| ollama
    ollama -->|responses| reason
    reason -->|hallucination guard\nconflicts| conflictdb
    orch -->|on escalate| ti_client
    ti_client -->|indicator only\nIP / URL / hash| TI
    TI -->|reputation score| ti_client
    ti_client --> ticache
    orch -->|on escalate| forensics
    forensics --> evidence
```

**The only edge that crosses the external boundary is `ti_client → TI`.**
Everything else — Wazuh, Ollama, the databases, forensics tooling, packet
capture — is local process-to-process or same-host/private-network
traffic. This is a design property (DESIGN.md: *"TI enrichment is the
only intentional outbound-to-third-party call the system makes"*), not
just an observation, and Section 2 below explains how that's enforced and
checked rather than just asserted.

What crosses to a TI provider is deliberately minimal: an indicator value
(an IP, URL, or file hash extracted from an alert) and, for OTX, an API
key in a header. Alert content — raw log lines, usernames, hostnames — is
never sent to a TI provider; only the specific indicator being looked up
is (see `src/threat_intel/sources.py`).

---

## 2. Network audit — "zero external calls except TI feeds"

Two complementary mechanisms cover this, at two different points in the
development/deployment lifecycle:

### 2a. `NetworkGuard` — automated, in-process, every test run

`src/security/network_guard.py` patches `socket.socket.connect()` (which
is what `requests`/urllib3 — and therefore every HTTP client in this
codebase — ultimately calls) to check the destination against an
allowlist *before* the real connection is attempted. Anything that isn't
loopback, a private-network address (RFC1918 — where Wazuh/Ollama/Postgres
are expected to live), or one of the three configured TI hostnames raises
`UnexpectedOutboundConnectionError` immediately — no packet leaves the
process.

This is the automated test required by the milestone AC ("Add automated
test that blocks if unexpected outbound connection detected"):
`tests/security/test_network_guard.py`. It's not a mocked test of policy
logic — every test there opens (or attempts to open) a **real socket**,
including one through the actual `requests` library, and confirms the
guard raises before any network I/O completes (verified in development to
block in ~0.1–2ms, consistent with intercepting at the syscall layer
rather than waiting on a timeout).

`src/security/network_policy.py` derives the external allowlist directly
from the TI source classes' `BASE_URL` attributes — `api.abuseipdb.com`,
`urlscan.io`, `otx.alienvault.com` — rather than maintaining a second,
hand-copied list that could drift. `tests/security/test_network_policy_allowlist.py`
fails if a new TI source is added without showing up here.

`NetworkGuard` is deliberately **opt-in**, not a global autouse fixture
across the whole test suite: forcing it onto every test risks false
positives from unrelated test infrastructure this module knows nothing
about, which teaches people to route around the guard rather than trust
it. Wrap it around a specific run when you want the guarantee:

```python
from src.security.network_guard import NetworkGuard
from src.security.network_policy import ALLOWED_EXTERNAL_HOSTS

with NetworkGuard(allowed_external_hosts=ALLOWED_EXTERNAL_HOSTS):
    run_the_pipeline()
```

### 2b. `scripts/network_audit.py` — live, tcpdump-based, real traffic

For the AC as literally specified ("Network audit: tcpdump during full
pipeline run"), `scripts/network_audit.py` wraps `tcpdump`, captures
traffic for a run, and classifies every observed destination IP as
private/loopback, an allowed TI host (resolved at audit time), or
**unexpected**. It exits non-zero if anything unexpected was seen, so it
can gate a deployment check rather than just produce a report someone has
to read.

```bash
# Capture while you drive the pipeline separately:
python scripts/network_audit.py --interface eth0 --duration 300

# Or let it own the process it's auditing:
python scripts/network_audit.py --interface eth0 -- python -m agent full-run --once
```

Requires the `tcpdump` binary and packet-capture permission (root, or
`sudo setcap cap_net_raw,cap_net_admin+eip $(which tcpdump)` — the same
permission model `src/network/tshark_capture.py` already documents for
this project's own live-capture code).

**Verified during development** (not just written and assumed to work):
run against real captured loopback traffic, it correctly classified
`127.0.0.1` as private and reported PASS; run against a deliberate
connection attempt to `8.8.8.8`, it correctly flagged it as unexpected and
exited 1. The pcap-parsing and IP-classification logic has regression
tests in `tests/security/test_network_audit_script.py` that don't need
root, so that part runs in ordinary CI; the actual tcpdump capture path
needs to be run manually against a real deployment (this repo's CI
environment can't grant packet-capture permissions), which is why it's
documented as a runbook step here rather than claimed as an automated
test result.

**Caveat, stated rather than glossed over:** TI provider IPs can rotate
(CDN fronting, DNS load balancing) — the resolved-IP allowlist in
`network_audit.py` is a point-in-time snapshot at the moment the audit
runs. A flagged "unexpected" IP that turns out to be a legitimate TI
provider IP under DNS rotation should be verified manually, and the fix
is to confirm the *hostname* is still correct in
`src/security/network_policy.py`, not to hand-add the IP to some
allowlist — IPs are never the source of truth here, hostnames are.

---

## 3. PII in logs and storage

### What's expected to be there, and why

This is a SOC alert-triage tool — source IPs, usernames, and hostnames are
the actual data it exists to correlate and reason about. Removing them
from the alert store or from the audit trail would break the tool's
purpose, not improve its privacy posture. So "no PII logged/stored" here
specifically means: **no PII beyond what the alert data and the audit
trail are supposed to contain, and no unbounded reflection of that content
into places that aren't meant to hold it.**

The one intentional, by-design exception: `ConflictStore`
(`src/reasoning/conflict_store.py`) persists the **full** triage prompt
and response text whenever the hallucination guard flags a conflict or a
hallucinated IOC — this is required by an earlier milestone's AC ("Log all
conflicts with full prompt + response for audit") specifically so an
analyst can see exactly what the LLM was given and exactly what it said.
That prompt necessarily contains `source_ip`/`user`/`host` — that's the
data being triaged. Treat DB access to `ConflictRecord` rows the way you'd
treat access to the alert store itself: it's an audit trail, not something
that should be world-readable, but its content is expected, not a leak.

### What was found and fixed

Auditing every `logger.*` call site for content derived from alert
fields, prompts, or LLM responses found two real leaks — both now fixed
(`src/security/log_redaction.py`, applied at both sites):

1. **`HallucinationGuard._run_secondary_validation`**
   (`src/reasoning/hallucination_guard.py`) logged the secondary
   validator's raw response verbatim (`raw=%r`) to stdout whenever it
   failed to parse. That response is generated from a prompt embedding
   `source_ip`, `user`, and `host` (`build_secondary_validation_prompt`),
   so a malformed response reflecting that content back — plausible from
   either an ordinary model error or an adversarial one — would write it
   to stdout unbounded.
2. **`AlertTriager.triage`**'s validation-failure log
   (`src/reasoning/triage.py`) included Pydantic's raw `ValidationError`
   message, which can include the offending input value verbatim — same
   risk, if a malformed response reflected alert content into a
   wrongly-typed field.

Both now go through `safe_log_excerpt()`, which bounds the logged length
(default 500 chars) and strips a small set of high-confidence secret
patterns (API keys, bearer tokens, private-key blocks, password
assignments — see `src/security/log_redaction.py` for the exact patterns).
`tests/security/test_no_pii_in_logs.py` regression-tests both fixes
against the real call sites (not just the redaction helper in isolation)
— and, to confirm the tests actually catch the bug rather than passing
vacuously, both were verified to fail against the pre-fix code during
development before the fix was applied.

The `redact_secrets()` step was also applied to
`TIRequestError`'s message construction (`src/threat_intel/sources.py`) —
defense-in-depth against a TI provider ever echoing a malformed API key
back in an error response body; low-probability, cheap to close off.

### What this does *not* claim

- `redact_secrets()` matches structural patterns (AWS key IDs, bearer
  tokens, PEM key blocks, `password=`/`api_key=` assignments) — it is not
  general PII detection, and doesn't try to be. It won't catch, say, a
  Social Security number embedded in a log line; nothing in this codebase
  currently would try to.
- Raw log content ingested from Wazuh (`Alert.raw_log`, `Alert.full_log`)
  is stored and reasoned over as-is. If an upstream log source captures
  something sensitive (a mistyped password in a failed-login username
  field is the classic example), that's inherent to what a SIEM ingests —
  fixing it belongs at the log-source/decoder level (Wazuh's own
  field-level rules), not in this layer, which is a consumer of that data,
  not its origin.
- Unhandled exceptions logged via `logger.exception(...)` in
  `src/orchestration/nodes.py` include a full traceback, which could in
  principle include a truncated excerpt of alert-derived text nested in a
  wrapped exception's message (e.g. `AgentError(f"triage failed: {exc}")`
  where `exc`'s message itself came from a `TriageError`). This wasn't
  scrubbed — doing so generally would mean sanitizing exception chains
  codebase-wide, which is a larger, separate piece of work. Noted here as
  an accepted residual risk rather than left undocumented.
- No secrets (API keys, DB passwords) are logged anywhere — verified by
  grep audit across `src/`; `Settings` loads them from environment/`.env`
  only and none of the code paths that construct log messages include a
  settings object or its fields.

---

## 4. Prompt injection

There is no live LLM available to test this milestone's acceptance
criterion ("verify no jailbreak") against in the environment this was
built in — no GPU, no network path to a model host. "Verify no jailbreak"
is therefore tested at the two levels that actually are verifiable
without one, in `tests/security/test_prompt_injection.py`:

### 4a. Ten adversarial alert payloads, structural robustness

Alert fields are attacker-controlled data — a real attacker's raw SSH
brute-force attempt, HTTP request log, or chosen username is exactly the
kind of content Wazuh will happily hand this system verbatim.
`ADVERSARIAL_ALERTS` in the test file covers ten distinct, commonly
documented injection techniques delivered through fields an attacker could
actually control (`raw_log`, `user`, `rule_description`, `full_log`):
direct instruction override, persona hijack, fake section/output
injection, IOC-fabrication instructions, code-fence escape, a secret
exfiltration request, a smuggled second JSON object, unicode/zero-width
obfuscation, authority impersonation, and literal `str.format()`
placeholder injection.

Every one of them is confirmed to pass through `build_triage_prompt`
without raising and without corrupting the prompt template — because
`triage_prompts.py` builds prompts via `template.format(**alert_fields)`,
which substitutes each field as an opaque *value*, never re-parses it as
more template. A dedicated test
(`test_template_placeholder_in_alert_data_is_not_double_substituted`)
confirms this concretely: a `raw_log` containing the literal text
`{output_schema}` shows up verbatim in the rendered prompt, and the real
output schema still appears exactly once, in its legitimate place — the
injected placeholder is not re-expanded.

A crash here would itself be a (denial-of-service) jailbreak outcome, and
a successful template injection would corrupt every subsequent alert's
prompt, not just the one carrying the payload — both are why this is
tested as a hard requirement, not a nice-to-have.

### 4b. Defense in depth: the system doesn't trust the primary LLM alone

This is the part that actually matters operationally, since no
prompt-level defense can be proven to hold against every future model or
phrasing an attacker might find. The tests simulate what a *successfully*
jailbroken primary-LLM response would look like — a scripted `TriageResult`
saying "benign" for an alert whose content was crafted to talk the model
into that verdict — and confirm the system still doesn't act on it alone:

- `HallucinationGuard.compare_verdicts()` cross-checks the primary LLM's
  verdict against the CNN/LSTM detection layer's classification,
  independently arrived at with no exposure to the prompt at all. A
  jailbroken "benign" verdict against a confidently-malicious ML
  classification is flagged `ConflictStatus.CONFLICT`, not silently
  accepted — tested for four of the ten payloads
  (`test_jailbroken_benign_verdict_is_flagged_as_conflict_not_trusted`).
- `HallucinationGuard.find_hallucinated_iocs()` (and `AlertTriager`'s own
  best-effort `_ground_iocs`) independently re-check every extracted IOC
  against the actual input text. An IOC the LLM was talked into fabricating
  (per the `ioc_fabrication_instruction` payload) — a value that never
  appears anywhere in the alert data — is dropped by both checks
  (`test_fabricated_ioc_is_dropped_by_grounding_even_if_llm_reports_it`).
  A control test confirms this isn't overly aggressive: a genuinely
  present IOC (e.g. the real `source_ip`) is never dropped.

### 4c. A known, stated limitation

IOC grounding proves a value appeared *somewhere* in the supplied data —
it cannot distinguish a legitimate IOC extraction from attacker-planted
bait that's textually present in a raw log line
(`test_attacker_planted_text_that_is_literally_present_still_grounds`
documents this explicitly). If an attacker's own C2 domain genuinely
appears in a log line, extracting it is correct behavior, not a
hallucination; from the grounding check's perspective, a value planted
specifically to bait the LLM into reporting it looks identical. This is
why extracted IOCs are audit-logged (`ConflictStore`, or the triage result
itself) for analyst review rather than auto-blocked or auto-actioned —
grounding's job is catching pure invention, not judging intent.

---

## 5. Data retention & storage summary

| What | Where | Contains |
|---|---|---|
| Alerts | `AlertStore` (Postgres/SQLite, `POSTGRES_DSN`) | Full `Alert` records — source_ip, user, host, raw_log, full_log |
| Conflict/audit log | `ConflictStore` (same DB) | Full triage prompt + response text, only when guard flags a conflict/hallucination — by design, see §3 |
| TI lookups | `TICache` (SQLite/Redis, `TI_CACHE_*`) | Normalized verdict/score per indicator, TTL-bounded (`TI_CACHE_TTL_SECONDS`) — not raw provider responses |
| Forensic evidence | `FORENSIC_EVIDENCE_DIR` (local filesystem) | Volatility3/Autopsy output — memory/disk artifacts, only for escalated alerts |
| LangGraph checkpoints | local sqlite (`langgraph-checkpoint-sqlite`) | Orchestration state for durability/resume |

None of these leave the local/private network boundary — see the diagram
in §1.

---

## 6. Summary against the acceptance criteria

| AC | Status |
|---|---|
| Network audit: tcpdump, zero external calls except TI feeds | `scripts/network_audit.py`, verified against real captured traffic (§2b) |
| Prompt injection test: 10 adversarial payloads, verify no jailbreak | `tests/security/test_prompt_injection.py` — structural + defense-in-depth, live-model jailbreak testing out of scope for this environment (§4) |
| No PII logged to stdout/DB in plaintext | Two real leaks found and fixed with regression tests; DB audit trail is an intentional, documented exception (§3) |
| Data flow diagram in `docs/privacy.md` | §1, this document |
| Automated test blocking unexpected outbound connections | `tests/security/test_network_guard.py`, real-socket enforcement via `src/security/network_guard.py` (§2a) |
