"""ContextWindow — cross-alert correlation context for the LLM reasoning layer.

Before an alert is handed to the LLM for triage, we pull in recent related
alerts (same source IP, user, or host) so the model can reason about
attack *chains* rather than a single isolated event, and summarise them
into a bounded token budget so the local Ollama model's context window
isn't blown out by a long history.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.models import Alert
from src.wazuh.storage import AlertStore

DEFAULT_WINDOW_SIZE = 10
DEFAULT_TOKEN_BUDGET = 2000

# Rough estimate of ~4 characters per token for English text — the
# standard rule-of-thumb absent a model-specific tokenizer. The project
# runs local Ollama models (e.g. phi4) whose exact tokenizer we don't
# ship, so this is deliberately a conservative approximation used only to
# decide when to trim context, not an exact count of what Ollama will
# consume.
_CHARS_PER_TOKEN = 4


def estimate_tokens(text: str) -> int:
    """Approximate the number of LLM tokens `text` will consume."""
    if not text:
        return 0
    return max(1, len(text) // _CHARS_PER_TOKEN)


@dataclass
class RelatedAlert:
    """A related alert, plus which correlation key(s) it matched on."""

    alert: Alert
    matched_on: list[str] = field(default_factory=list)  # subset of {"source_ip", "user", "host"}


@dataclass
class CorrelationContext:
    """The built correlation context for a single triage alert: the related
    alerts that fit the token budget, and the summary text ready to be
    dropped into the LLM prompt."""

    alert_id: str
    related_alerts: list[RelatedAlert]
    summary_text: str
    token_estimate: int
    truncated: bool  # True if more related alerts existed than fit the token budget


class ContextWindow:
    """Fetches and summarises the alerts related to a given alert, for use
    as cross-alert correlation context in the LLM reasoning layer."""

    def __init__(
        self,
        store: AlertStore,
        window_size: int = DEFAULT_WINDOW_SIZE,
        token_budget: int = DEFAULT_TOKEN_BUDGET,
    ) -> None:
        self.store = store
        self.window_size = window_size
        self.token_budget = token_budget

    def fetch_related(self, alert: Alert) -> list[RelatedAlert]:
        """Fetch up to `window_size` most recent alerts sharing a source IP,
        user, or host with `alert`, newest first. Only looks at alerts at or
        before `alert.ts` — correlation is about what led up to this alert,
        not what happened after it (relevant when reprocessing history)."""
        host = alert.agent_id or alert.agent_name

        related = self.store.find_related(
            source_ip=alert.source_ip,
            user=alert.user,
            host=host,
            exclude_alert_id=alert.id,
            before=alert.ts,
            limit=self.window_size,
        )

        results: list[RelatedAlert] = []
        for related_alert in related:
            matched_on: list[str] = []
            if alert.source_ip and related_alert.source_ip == alert.source_ip:
                matched_on.append("source_ip")
            if alert.user and related_alert.user == alert.user:
                matched_on.append("user")
            if host and host in (related_alert.agent_id, related_alert.agent_name):
                matched_on.append("host")
            results.append(RelatedAlert(alert=related_alert, matched_on=matched_on))
        return results

    def build(self, alert: Alert) -> CorrelationContext:
        """Fetch related alerts and summarise them to fit the token budget."""
        related = self.fetch_related(alert)  # newest first

        kept: list[RelatedAlert] = []
        running_tokens = 0
        truncated = False
        for related_alert in related:
            line = self._format_line(related_alert)
            line_tokens = estimate_tokens(line)
            if kept and running_tokens + line_tokens > self.token_budget:
                # Budget reached — everything older than this gets dropped.
                # Recency matters most for spotting a live campaign, so we
                # keep the most recent alerts and drop the oldest, not the
                # other way round.
                truncated = True
                break
            kept.append(related_alert)
            running_tokens += line_tokens

        # Present chronologically (oldest -> newest) so the LLM reads the
        # sequence in the order it actually happened.
        kept_chronological = sorted(kept, key=lambda ra: ra.alert.ts)
        summary_text = "\n".join(self._format_line(ra) for ra in kept_chronological)

        return CorrelationContext(
            alert_id=alert.id,
            related_alerts=kept_chronological,
            summary_text=summary_text,
            token_estimate=estimate_tokens(summary_text),
            truncated=truncated,
        )

    @staticmethod
    def _format_line(related_alert: RelatedAlert) -> str:
        a = related_alert.alert
        bits = [f"[{a.ts.isoformat()}]", f"severity={a.severity.value}"]
        if a.rule_description:
            bits.append(a.rule_description)
        if a.source_ip:
            bits.append(f"src_ip={a.source_ip}")
        if a.user:
            bits.append(f"user={a.user}")
        host = a.agent_id or a.agent_name
        if host:
            bits.append(f"host={host}")
        bits.append(f"(id={a.id}, matched: {','.join(related_alert.matched_on) or 'unknown'})")
        return " ".join(bits)
