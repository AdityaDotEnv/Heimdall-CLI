# Evidence-graded verdicts and framework-guided mitigation

*Issue #158 (QoL#7). Code: `src/reasoning/verdict.py`,
`src/mitigation/knowledge_base.py`. Tests: `tests/reasoning/test_verdict.py`,
`tests/mitigation/`.*

## The defect

The system could report a confident verdict resting on almost nothing. A model
saying *"malicious, 0.95"* about an alert that was never corroborated, whose
detectors declined to score it, and for which no forensics ran, produced the
same headline as a verdict with three independent signals behind it.

And even above the expected confidence, the output often had no useful next
step — a finding with no answer to "so what do I do".

## Four dimensions, kept apart

The issue requires these distinguished rather than merged into one percentage:

| Dimension | Answers | Where |
|---|---|---|
| Detection confidence | How sure did the model say it was? | model output |
| Evidence completeness | How much of the evidence we would expect is present? | `EvidenceProfile` |
| Investigation certainty | How many **independent** signals agree? | `Signal` list |
| Severity | How bad would it be, per the source's rule? | the alert |
| *Mitigation confidence* | Is this action supported for this finding? | per recommendation, in the KB |

Mitigation confidence is deliberately not a property of the verdict. It belongs
to each recommendation.

### Evidence completeness

A ratio of *what we looked for*, not an absolute — "we have two of the five
things we would want". An absolute score would imply a scale nobody defined.

Weights say which absences matter. A missing decoder name is a curiosity; a
missing `raw_log` means nobody can check the finding by hand, so it carries the
most. **A detector that declined to score counts as no detector output** — the
schema gate refusing is not a classification.

### Independence

`Signal.independent` is what makes corroboration mean anything. The **secondary
validator is marked not independent**, because it is shown the primary's answer
— counting it would let one model agreeing with itself look like two sources
agreeing. The fallback model (#157) is independent; it is not told the primary's
verdict.

## The six verdicts

| Verdict | Requires |
|---|---|
`confirmed_malicious` | ≥2 independent agreeing signals, confidence ≥ 80%, evidence above the floor, guard clean |
`likely_malicious` | corroboration **or** high confidence, but not both |
`suspicious` | one uncorroborated signal, **or** a genuine conflict |
`benign` | everything that spoke says benign, with adequate evidence |
`inconclusive` | nothing took a position |
`insufficient_evidence` | too little evidence to form a view |

`inconclusive` and `insufficient_evidence` are kept apart on purpose. The first
means the signals disagree and nothing resolved it; the second means there was
not enough to form a view at all. An analyst does different things about each —
resolve the conflict, or go and collect something.

### The rule that makes this more than relabelling

**Evidence completeness can veto.** Below the floor (34%), the verdict is
`insufficient_evidence` regardless of claimed confidence. A 99% verdict with
nothing behind it is not a confirmed finding; it is an unverifiable claim, and
saying so is more useful than ranking it above a corroborated 70%.

The rationale says so explicitly: *"a model reported 99% confidence, but
confidence alone does not establish a verdict without evidence to support it"*.

Two further constraints:

- **One agreeing signal is never `confirmed`**, however confident. A single
  model agreeing with itself is not corroboration.
- **A guard-flagged verdict cannot be `confirmed`**, and a guard-flagged benign
  verdict becomes `suspicious` — a flagged verdict does not get to be the benign
  one.

`80%` matches the fallback threshold from #157 so the two policies draw the line
in the same place; a test pins them together.

## The mitigation knowledge base

15 entries, each carrying every field the issue lists: finding type, required
evidence, ATT&CK references, OWASP category where applicable, the action, the
expected benefit, the operational impact, reversibility, priority, and whether
approval is required.

### OWASP only where the finding is about an application

The issue is explicit and it matters. Tagging an SSH brute force with *"A07
Identification and Authentication Failures"* is framework-dressing: it makes a
report look rigorous and teaches an analyst nothing.

So **3 of 15 entries carry an OWASP category** — injection, broken
authentication, and broken access control, all against an application or API.
The other 12 are infrastructure findings and carry none. Tests assert both
directions: every OWASP-tagged entry's finding type mentions an application, and
the lateral-movement, ransomware and exfiltration entries carry none.

### No entry contains a command

Actions are **described, not scripted**. The issue forbids generating
destructive shell commands from unvalidated model output, and the structural way
to honour that is for the recommendation layer to have no mechanism for emitting
a command at all.

### Operational impact is stated honestly

Every entry says what it costs. *"Isolating a host removes it from the network
and its services become unreachable"*; *"stopping the file service is a
deliberate outage for every user of it"*. A mitigation with no stated cost
invites being applied without thought.

Every entry that is not fully reversible requires approval — asserted by a test
rather than left to care.

## Reviewing what a model suggested

The LLM may suggest anything. A suggestion becomes a *recommendation* only if it
matches an entry and the evidence that entry requires is present.

| Status | Meaning | Shown? |
|---|---|---|
| `verified` | matches an entry, evidence present | yes, as a recommendation |
| `unverified` | plausible but unmatched, or evidence missing | yes, **labelled** |
| `rejected` | must not be shown as advice | no |

**Rejection happens before matching**, because a destructive command that
happens to match an entry is still a destructive command. Thirteen command
shapes are rejected, including recursive deletes, disk wipes, reformats,
shutdowns, firewall flushes, destructive SQL, permission weakening, downloads
piped into a shell, and unconditional kills.

A suggestion valid for a *different* finding is `unverified`, not `verified` — a
correct mitigation for the wrong alert is not a recommendation.

## Next steps are never empty

`next_steps()` always returns something actionable. When nothing can be safely
recommended — no matching entry, or no evidence to support one — the
investigative steps still answer the question:

> Collect the evidence the recommendations above need before acting on them.
> Correlate against other alerts sharing this host, account or address.
> Confirm from the source logs that the activity happened as the alert describes.
> Establish whether the activity was authorised, by asking the asset owner.

Recommended, unverified and rejected are kept in **separate lists**, so an
analyst can tell a framework-backed call from a model's idea at a glance. A
verified suggestion is not listed twice — its matched entry is already in the
recommendations.

## Traceability

Every recommendation carries its `basis` (which technique or finding type
matched), its framework references, and its `missing_evidence`. Every verdict
carries a `rationale` list explaining why that category and not an adjacent one.
Both serialise, so the reasoning survives into a report.

## What is not addressed

- **Nothing here executes anything.** These are recommendations; execution goes
  through the approval gate (#117), and the two are deliberately separate
  surfaces. A recommendation is distinguishable from an executed action because
  they live in different records.
- **The knowledge base is hand-curated and small.** 15 entries covering the
  techniques this system actually produces, not a general catalogue. An
  unmatched technique yields investigative steps rather than invented advice,
  which is the correct failure but is still a gap in coverage.
- **The evidence floor of 34% is a judgement, not a measurement.** It was chosen
  so that an alert with no raw log and no detector output falls below it. It has
  not been tuned against labelled outcomes.
- **OWASP coverage is three categories**, the ones this system can plausibly
  observe. It is not the full Top 10, and the API Security Top 10 is not
  represented at all.
- **The verdict is not yet wired into the investigation graph.** The module is
  complete and tested; connecting it to `resolve_triage` and the report renderer
  changes behaviour across the pipeline and belongs with QoL#9's severity
  workflows.

## Related

- `docs/model_fallback.md` — the fallback signal (#157)
- `docs/challenge/ai-governance.md` — risk tiers and the human-in-the-loop policy
- `docs/response.md` — containment actions and the approval gate
