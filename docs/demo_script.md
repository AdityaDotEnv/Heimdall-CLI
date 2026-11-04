# Five-minute demo script

*Issue #123 (TG#8). Run it with `scripts/run_attack_demo.py`.*

Three runs, about five minutes: a phishing-led credential compromise taken from
alert to containment, an APT with lateral movement, and a benign control that is
correctly left alone.

## Before you start

```bash
.venv/bin/python scripts/run_attack_demo.py all --no-llm --no-explain --auto-approve
```

Run that once as a rehearsal. It takes a few seconds, is deterministic for a
given `--seed`, and will tell you immediately whether the machine is ready. The
exit code is non-zero if an attack run failed to contain anything or the control
run contained something, so you do not have to read the output to know.

Decide two things in advance:

**Live model or stand-in.** With Ollama running, triage uses it and each run
takes 15-20 seconds longer. Without it — or with `--no-llm` — the demo uses a
documented stand-in rule and says so on screen every time. Both are defensible;
pick deliberately. For a timed slot, `--no-llm` removes the one variable you
cannot control.

**Manual or `--auto-approve`.** Without the flag the run stops and waits for you
to type `y`. That pause *is* the product and it is worth showing live. Use
`--auto-approve` for a recording, where a prompt waiting on input looks like a
hang.

Save a fallback before you go on stage:

```bash
.venv/bin/python scripts/run_attack_demo.py all --no-llm --auto-approve \
    --transcript /tmp/demo-fallback.txt
```

If the live run fails, show that file. There is no video committed to this
repository; record one with `asciinema rec` or `script` if your slot requires it.

---

## Run 1 — Phishing-led credential compromise (~2 min)

```bash
.venv/bin/python scripts/run_attack_demo.py phishing
```

> A spearphishing link harvests an employee's credentials. The attacker signs in
> with them, moves laterally over SMB, and stages an archive for exfiltration.

### Expected output

```
  ingest                       ok     0.00s  59 alerts from the phishing-credential generator (seed 7)
  correlate                    ok     0.00s  59 alerts → 13 entity groups; the attack is one incident
                                             of 11 alerts, the rest are background singletons
  detect                       refused 0.00s schema gate declined: 2.4% of the nslkdd_41 features
                                             present, below the 90% minimum...
  triage                       ok    14.97s  verdict escalate at 90% via live:phi4-mini
  map to ATT&CK                ok     0.00s  1. TA0010  Exfiltration  (1 technique(s))
  recommend                    ok     0.00s  block_ip 10.1.0.11; isolate_host workstation-006
  submit to the approval gate  ok     0.04s  0 auto-approved under policy, 2 waiting for a human
```

### Talking points, in order

**On `correlate`.** "Fifty-nine alerts in. Thirteen entity groups out, and one of
them holds eleven alerts that share a host, an account and an address — that is
the attack. The other twelve are background noise that happened once each. This
is the number that matters operationally: the analyst gets one case, not
fifty-nine tickets."

**On `detect` saying *refused*.** Do not skip this. It is the strongest moment in
the demo if you frame it correctly:

> "The sequence model declined to classify. It was trained on NSL-KDD
> network-flow features and a Wazuh log alert carries one of the forty-one it
> needs. Rather than produce a verdict from 2% of its inputs, the schema gate
> refuses. A system that answered anyway would be guessing, and you would have no
> way to tell which answers were guesses."

If someone asks whether that means detection does not work: it means *this alert
source* does not feed *this model*. The detector runs on network flow data; the
honest architecture keeps the two separate rather than coercing one into the
other.

**On `triage`.** "Escalate at 90%." If you are on the stand-in, say so out loud —
the screen already does: "that is a severity-and-tactic rule, not the reasoning
path."

**On `recommend`.** "Two actions proposed, each with a reason and an ATT&CK
reference. Note what it wants to block: `10.1.0.11` is *internal* — the
compromised workstation's own address. The risk tier is HIGH precisely because
blocking an internal address can cause the outage it was meant to prevent. The
system is not allowed to do that on its own."

**On the approval pause.** This is the point of the whole system. Let it sit for
a beat.

> "Nothing has happened yet. Two actions are waiting, each one labelled with its
> blast radius and why it needs a person. I can approve, reject, or walk away —
> and if I walk away it expires and nothing runs. Failing safe means asking."

Type `y` twice.

**On the audit trail.** Read two or three lines aloud.

> "Eight records. Proposed, approval requested, approved, executed — who, when,
> why, and what happened. Each record's hash covers the one before it, so
> removing or editing any of them invalidates everything after. The chain is
> verified at the end of every run. This is the answer to 'why is that host off
> the network', six weeks later, to an auditor."

**On rollback.** "Both containments withdrawn. Zero still in force. The machine is
back on the network and the withdrawal is in the log too."

**On the metrics table.** "MTTD and MTTR, wall clock, this run, this machine. In
manual mode MTTR includes however long I took to decide — which is honest,
because that delay is real in production. If you want the comparison against a
rule-based baseline, that is `results/comparison.md`, and it does not flatter us
everywhere."

---

## Run 2 — APT with lateral movement (~1.5 min)

```bash
.venv/bin/python scripts/run_attack_demo.py apt --auto-approve
```

> Brute force gets an account, privilege escalation follows, then lateral
> movement across the estate and exfiltration to external infrastructure.

Move faster here — the audience has seen the shape. Two things are different and
worth a sentence each:

**A different containment.** "Different attack, different response:
`disable_account pchen11` instead of isolating a host. The account is the thing
that was stolen, so the account is the thing to contain. Blocking an IP would not
stop a credential being used from somewhere else."

**A longer kill chain.** "Thirty-one alerts in one incident, across more of the
ATT&CK chain. Same single case for the analyst."

---

## Run 3 — The benign control (~1 min)

```bash
.venv/bin/python scripts/run_attack_demo.py benign
```

> Activity built to look like the attack: an out-of-hours login from a known
> device, a bulk file read by a backup service, a password reset.

### Expected output

```
  triage                       ok    17.59s  verdict monitor at 80% via live:phi4-mini
  recommend                    refused 0.00s verdict is monitor; containment is only proposed
                                             for escalate

╭───────────────── Control run: nothing was contained ─────────────────╮
│ Verdict: monitor                                                      │
│ Containment proposed: none                                            │
│ Containment executed: none                                            │
╰───────────────────────────────────────────────────────────────────────╯
```

### Talking point

> "This is the run that decides whether any of the rest is useful. Forty-three
> alerts of activity deliberately built to look suspicious — out-of-hours access,
> bulk file reads, a password reset. Verdict: monitor. Nothing proposed, nothing
> contained, nothing for a human to answer.
>
> A system that contains an attack is easy. A system that contains an attack and
> leaves this alone is the one you can actually deploy, because the other kind
> gets switched off in a fortnight."

Close here. It is the strongest note to end on.

---

## Questions you should expect

**"Is this touching anything real?"** No. Containment goes to
`SimulatedBackend`, which writes to a local database and nothing else, and it is
the default everywhere. Acting on a real system means implementing the
`ResponseBackend` interface and configuring it deliberately; nothing in the demo
path can reach a firewall, a domain controller or an endpoint.

**"Is the attack data real?"** No, and the reports say so in the first paragraph.
Every event comes from `scripts/enterprise_event_generator` against a simulated
network. Ground truth is attached to each event under a separate key that is
stripped before anything scores it.

**"What does it get wrong?"** Say it plainly — there is a measured answer in
`results/comparison.md`. On these scenarios Heimdall cuts the analyst's queue by
about 84% on the APT stream and detects it roughly 12× faster than the rule-based
baseline. It is also *slower* than the baseline on the phishing stream, costs
*more* analyst steps on ransomware, and opens cases on an attack-free stream
where the baseline opens none. That report states every assumption behind those
numbers and labels them as synthetic-data results.

**"Why did detection refuse?"** See the Run 1 talking point. It is the schema
gate, not a failure.

**"Could a prompt injection in the alert make it stand down?"** Not to benign.
Alert fields are substituted into the prompt as values, never re-parsed as
template, and the verdict is cross-checked against the detection layer — so even
a primary model talked into a confident benign answer does not produce a benign
decision. See `tests/security/test_prompt_injection.py` and
`src/reasoning/decision_policy.py`, which tabulates the outcome of every failure
and disagreement mode.

---

## If it goes wrong

| Symptom | Cause | What to do |
|---|---|---|
| `triage stand-in in use` | no Ollama reachable | Expected without a model. Say so and continue; the screen already says it. |
| Triage takes 30s+ | cold model, first call | Use `--no-llm`, or warm it with one run beforehand. |
| `detect` says *refused* | the schema gate | Not a fault. It is a talking point. |
| The prompt appears to hang | manual approval waiting | Type `y`. Or use `--auto-approve`. |
| An attack run contains nothing | real failure | Exit code is 1. Fall back to the saved transcript. |

## Related

- `scripts/run_attack_demo.py` — the demo
- `results/comparison.md` — the quantified comparison against a rule baseline (#119)
- `docs/baseline.md` — how that comparison is measured, and its limits
- `docs/approval_audit.md` — the approval gate and the audit log (#117)
- `docs/response.md` — containment actions, risk tiers and the backend interface (#116)
