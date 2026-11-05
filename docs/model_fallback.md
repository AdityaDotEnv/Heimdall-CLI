# Fallback model routing

*Issue #157 (QoL#6). Code: `src/reasoning/fallback.py`,
`src/reasoning/antares_fallback.py`. Tests:
`tests/reasoning/test_fallback.py`.*

When the primary reasoning model is unsure or unavailable, ask a second model
rather than acting on a weak answer. The trigger is a threshold on the primary's
reported confidence, defaulting to 80%.

## What that confidence number is — and is not

The issue asks to establish this rather than assume it, so, plainly:

**It is the primary model's own claim about itself.** The triage prompt asks for
`"confidence": <float 0.0–1.0>` and the model fills the field in. Nothing
measures it against outcomes. Nothing in this repository has ever calibrated it.
A model reporting `0.9` has emitted a token, not a 90% long-run hit rate.

Two consequences that shape the whole design:

1. **The threshold is a routing trigger, not a probability.** Crossing it does
   not mean the verdict is right; failing it does not mean the verdict is wrong.
   It means "this one is worth a second opinion", which is a cheap and
   defensible thing to key a second model call on.
2. **No claim is made about what 80% buys you.** Calibrating self-reported
   confidence against labelled outcomes is real work that has not been done
   here. Until it is, the figure is a policy knob.

## The routing policy

```python
from src.reasoning.fallback import FallbackPolicy, should_fall_back

decision = should_fall_back(triage, failure=None, policy=FallbackPolicy.from_settings(settings))
decision.triggered   # bool
decision.reason      # FallbackReason
decision.detail      # "primary confidence 42% is below the 80% threshold"
```

| Condition | Reason | Falls back |
|---|---|---|
| Confidence ≥ threshold | `not_triggered` | no |
| Confidence < threshold | `low_confidence` | yes |
| **No confidence value at all** | `no_confidence` | **yes** |
| No primary verdict | `primary_not_run` | yes |
| Primary unavailable / timed out / unparseable / errored | `primary_*` | yes, if `on_primary_failure` |
| Policy disabled | `disabled` | no |

Two boundary decisions worth stating:

- **`0.80` is "at or above", so it does not trigger.** An off-by-one there makes
  every confident verdict pay for a second model call.
- **A missing confidence falls back rather than being trusted.** An answer that
  will not say how sure it is has not earned the benefit of the doubt. Treating
  absent as high is the quiet failure mode here.

A failure takes precedence over a high confidence: a verdict that arrived
alongside a parse failure is not a verdict to retain.

## What Antares-350M actually is

**A vulnerability-localization agent.** It was trained on multi-turn
trajectories that reason in `<think>` blocks and issue one `<tool_call>` per
turn against a terminal tool, to find which files in a repository are vulnerable
to a given CWE. Its native interface is `investigate(cwe_id, description)`.

Alert triage is a different question, so **this is a repurposing** — the same
repurposing `AntaresSecondaryAdapter` already does for secondary validation.
The honest consequences are built into the code rather than left in a comment:

- Every assessment carries `outside_trained_domain=True` and a `domain_note`
  naming the mismatch.
- The renderer prints that caveat in the output a reader sees.
- `no_opinion` is a first-class verdict and the expected answer when the alert
  is outside what the model can assess. A model declining is behaving correctly.

A 350M model answering off-domain is a second opinion worth having when the
primary is unsure. It is not an authority, and nothing here presents it as one.

## The request uses its specialized format

The request goes through the tokenizer's chat template, never as a bare
natural-language prompt. **If the tokenizer is unavailable the fallback reports
that it could not run** rather than sending a plain prompt the model was not
trained to read — a test asserts nothing is sent in that case. Sending a bare
prompt to a chat-template model is where malformed output starts.

The response is parsed for a single JSON object, tolerating the `<think>` block
and code fences that are part of Antares' trained format:

```python
{"verdict": "malicious"|"suspicious"|"benign"|"inconclusive"|"no_opinion",
 "confidence": 0.0-1.0,
 "reasoning": "<one sentence>"}
```

Verdicts are **mapped**, not accepted verbatim — an unrecognised string becomes
`no_opinion` instead of flowing through as something nothing downstream
understands.

## Three rules that are enforced, not just intended

**The fallback's confidence is its own.** The primary's number is never copied
across; a response without a usable confidence reports `None`. An out-of-range
or non-numeric value becomes `None` rather than being clamped — a model that
answered "very high" has not given a number, and inventing one for it is exactly
the fabrication this layer exists to prevent.

**The natural-language text is built by template.** `render_assessment()` is a
pure function of the structured answer. No second model translates it, so there
is no mechanism by which a missing field could be invented.

**The translation is validated against the structured response.**
`check_translation()` fails on three things: a verdict the model did not give, a
number appearing nowhere in the structured answer, and reasoning text that was
dropped. The test suite tampers with a rendered string in each of those ways and
asserts each is caught.

## What is recorded

`RoutingRecord` keeps the primary and fallback responses **separate**, because a
single merged verdict loses which model said what — the first thing a reviewer
asks:

```json
{
  "routing":   {"triggered": true, "reason": "low_confidence", "threshold": 0.8,
                "primary_confidence": 0.42},
  "primary":   {"model": "phi4-mini", "verdict": "escalate", "confidence": 0.42},
  "fallback":  {"model": "cisco-antares-350m", "verdict": "suspicious",
                "confidence": 0.62, "outside_trained_domain": true, "ran": true},
  "translation": {"valid": true, "problems": []}
}
```

## Configuration

| Setting | Default | Effect |
|---|---|---|
| `LLM_FALLBACK_ENABLED` | `true` | Master switch |
| `LLM_FALLBACK_CONFIDENCE_THRESHOLD` | `0.80` | Below this, route to the fallback |
| `LLM_FALLBACK_ON_FAILURE` | `true` | Whether primary failures also route, separately from low confidence |
| `ANTARES_TOKENIZER_PATH` | *unset* | Required. Without it the fallback reports unavailable |
| `LLM_VALIDATOR_MODEL` | `cisco-antares-350m` | The fallback model tag |

## What is not addressed

- **The confidence threshold is uncalibrated**, as above. The useful next step
  is scoring primary confidence against the labelled triage benchmark to find
  out what 80% actually corresponds to — at which point the default should be
  set from data rather than from the issue.
- **Antares has not been evaluated on alert triage.** It is wired in, its output
  is normalised, and its off-domain use is disclosed. How *good* its second
  opinions are is unmeasured, and no claim is made.
- **The fallback does not change the final verdict on its own.** It records a
  second opinion; `resolve_triage` still decides, and a secondary opinion can
  raise severity but never clear an alert
  (`docs/challenge/ai-governance.md`).
- **No cost accounting.** Each fallback is an extra model call and nothing
  tracks the volume.

## Related

- `src/reasoning/decision_policy.py` — how verdicts and disagreements resolve
- `docs/challenge/ai-governance.md` — the model-role and fail-safe rules
- `docs/prompts.md` — prompt versioning
