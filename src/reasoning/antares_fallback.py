"""Asking Antares-350M for a triage second opinion (issue #157, QoL#6).

The routing policy lives in :mod:`src.reasoning.fallback`. This is the adapter
that actually asks the model and normalises what comes back.

**Antares' interface is not text-in/text-out.** It is a chat-template model
trained on agent trajectories: ``<think>`` blocks and one ``<tool_call>`` per
turn against a terminal tool, submitting a verdict through
``submit_vulnerable_files``. So the request is built through the tokenizer's
chat template -- the same path :class:`AntaresSecondaryAdapter` already uses --
and never as a bare natural-language prompt. If the tokenizer is unavailable,
the fallback reports that it could not run rather than falling back to a plain
prompt the model was not trained to read.

**It is being asked outside its trained task.** Antares localises CWEs in
source trees; alert triage is a different question. Every assessment this
produces is marked ``outside_trained_domain``, and the renderer prints the
caveat. That is not a hedge -- a 350M model answering off-domain is a second
opinion worth having when the primary is unsure, and treating it as an
authority would be wrong.

**Its confidence is its own.** The primary's number is never copied in. A
response without a confidence field reports ``None``.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Optional

from src.reasoning.fallback import FALLBACK_VERDICTS, FallbackAssessment

logger = logging.getLogger(__name__)

_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)
_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)

#: Why the caveat is on every result from this adapter.
DOMAIN_NOTE = (
    "Antares-350M was trained to localise CWE vulnerabilities in source code, not to "
    "triage security alerts, so this is a second opinion rather than an authority"
)

#: The model must answer in this shape. Deliberately small: a 350M model asked
#: for a large schema produces malformed output, and a malformed answer is
#: worth less than a narrow one.
_SYSTEM_PROMPT = (
    "You are a second-opinion security analyst. You are reviewing one alert that a "
    "primary model was not confident about. Respond with a single JSON object and "
    "nothing else: "
    '{"verdict": "malicious"|"suspicious"|"benign"|"inconclusive"|"no_opinion", '
    '"confidence": 0.0-1.0, "reasoning": "<one sentence grounded in the alert data>"}. '
    'Use "no_opinion" if the alert is outside what you can assess from the data given. '
    "Do not call any tools. Do not invent evidence that is not in the alert."
)

#: Mapped rather than accepted verbatim, so an unexpected string becomes
#: no_opinion instead of flowing through as a verdict nothing understands.
_VERDICT_ALIASES: dict[str, str] = {
    "malicious": "malicious",
    "confirmed_malicious": "malicious",
    "likely_malicious": "malicious",
    "suspicious": "suspicious",
    "benign": "benign",
    "false_positive": "benign",
    "inconclusive": "inconclusive",
    "insufficient_evidence": "inconclusive",
    "insufficient_data": "inconclusive",
    "no_opinion": "no_opinion",
    "unknown": "no_opinion",
}


class AntaresFallback:
    """Runs Antares as a triage second opinion and normalises the answer."""

    def __init__(self, antares_client: Any, *, model: Optional[str] = None) -> None:
        self._client = antares_client
        self.model = model or getattr(antares_client, "model", "cisco-antares-350m")

    @property
    def available(self) -> bool:
        """Whether the specialized interface can be used at all."""
        if self._client is None:
            return False
        try:
            return self._client.tokenizer is not None
        except Exception:  # noqa: BLE001 - an unset tokenizer path raises
            return False

    def assess(self, alert_summary: str, *, primary_note: str = "") -> FallbackAssessment:
        """Ask for a second opinion on one alert.

        Never raises. Every failure path returns an assessment with ``ran``
        False and the reason, because a fallback that throws turns "the primary
        was unsure" into "the investigation crashed".
        """
        assessment = FallbackAssessment(
            model=self.model,
            outside_trained_domain=True,
            domain_note=DOMAIN_NOTE,
        )

        if self._client is None:
            assessment.failure = "no Antares client is configured"
            return assessment

        try:
            tokenizer = self._client.tokenizer
        except Exception as exc:  # noqa: BLE001
            # Reported, not worked around. Sending a bare prompt to a model
            # trained on a chat template is how malformed output starts.
            assessment.failure = f"the Antares chat template is unavailable: {exc}"
            logger.warning("antares fallback unavailable: %s", exc)
            return assessment

        user_message = alert_summary if not primary_note else (
            f"{alert_summary}\n\nThe primary model was not confident: {primary_note}"
        )
        messages = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ]

        try:
            formatted = tokenizer.apply_chat_template(
                messages, tools=None, add_generation_prompt=True, tokenize=False
            )
            generation = self._client.llm.generate(
                formatted,
                model=self._client.model,
                json_format=False,
                raw=True,
                timeout=getattr(self._client, "timeout", None),
            )
        except Exception as exc:  # noqa: BLE001
            assessment.failure = f"{type(exc).__name__}: {exc}"
            logger.warning("antares fallback generation failed: %s", exc)
            return assessment

        parsed = parse_antares_response(getattr(generation, "text", "") or "")
        if parsed is None:
            assessment.failure = "the response did not contain a parseable JSON object"
            assessment.structured = {"raw": _strip_thinking(getattr(generation, "text", ""))[:2000]}
            return assessment

        assessment.ran = True
        assessment.structured = parsed
        assessment.verdict = _VERDICT_ALIASES.get(
            str(parsed.get("verdict", "")).strip().lower(), "no_opinion"
        )
        assessment.confidence = _own_confidence(parsed)
        assessment.reasoning = str(parsed.get("reasoning", "") or "").strip()
        return assessment


def parse_antares_response(text: str) -> Optional[dict[str, Any]]:
    """Extract the JSON object from an Antares turn.

    The model emits ``<think>`` blocks and may fence its JSON, both of which
    are part of its trained format rather than noise to be rejected. Anything
    with no JSON object at all returns None.
    """
    cleaned = _strip_thinking(text)
    cleaned = _CODE_FENCE_RE.sub(r"\1", cleaned).strip()

    start = cleaned.find("{")
    end = cleaned.rfind("}") + 1
    if start == -1 or end <= start:
        return None
    try:
        parsed = json.loads(cleaned[start:end])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _strip_thinking(text: str) -> str:
    return _THINK_RE.sub("", text or "")


def _own_confidence(parsed: dict[str, Any]) -> Optional[float]:
    """The fallback's confidence, or None.

    Out-of-range and non-numeric values become None rather than being clamped.
    A model that answered "very high" has not given a number, and inventing
    one for it would be exactly the fabrication this module exists to avoid.
    """
    value = parsed.get("confidence")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not 0.0 <= number <= 1.0:
        return None
    return number


def summarise_alert(alert: Any) -> str:
    """The alert as text for the fallback, from observed fields only.

    No verdict, no detector output, and no mention of what the primary
    concluded beyond the caller's explicit note -- a second opinion that was
    told the first answer is not independent of it.
    """
    def value(name: str) -> Any:
        return alert.get(name) if isinstance(alert, dict) else getattr(alert, name, None)

    lines: list[str] = []

    def add(label: str, content: Any) -> None:
        """Append a line only when there is something to say.

        Built by omission rather than by filtering formatted strings: a
        "level None" that happens not to end in None slips past a filter, and
        feeding the model the word "None" invites it to reason about a field
        that does not exist.
        """
        if content is None or content == "" or content == []:
            return
        lines.append(f"{label}: {content}")

    severity = value("severity")
    severity_text = getattr(severity, "value", severity)
    level = value("severity_raw")
    if severity_text is not None and level is not None:
        severity_text = f"{severity_text} (source level {level})"
    add("Alert id", value("id"))
    add("Time", value("ts"))
    add("Severity", severity_text)

    rule_id, rule_description = value("rule_id"), value("rule_description")
    if rule_id and rule_description:
        add("Rule", f"{rule_id} - {rule_description}")
    else:
        add("Rule", rule_id or rule_description)

    add("Host", value("agent_name") or value("agent_id"))
    add("Account", value("user"))
    add("Source address", value("source_ip"))
    add("Destination address", value("dest_ip"))

    attack = [*(value("mitre_tactics") or []), *(value("mitre_techniques") or [])]
    if attack:
        add("ATT&CK from the source rule", ", ".join(map(str, attack)))

    raw = value("raw_log")
    if raw:
        add("Raw log", str(raw)[:400])
    return "\n".join(lines)
