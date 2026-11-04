#!/usr/bin/env python3
"""Export an ATT&CK Navigator layer for a run (issue #120, TG#5).

Produces a layer JSON that opens in https://mitre-attack.github.io/attack-navigator/
so the techniques an incident touched can be seen on the matrix.

    .venv/bin/python scripts/export_attack_navigator.py --alert demo-03
    .venv/bin/python scripts/export_attack_navigator.py --demo -o layer.json

Techniques are scored by how they were established, not by severity:

    3  curated dataset mapping or a SIEM tag   -- grounded
    2  rule-group fallback                     -- inferred from the rule
    1  cited by the model and validated        -- plausible, lower trust

Keeping those apart on the matrix matters: a reviewer looking at coverage
should be able to tell which squares are lit by evidence and which by a
language model's say-so.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

#: Navigator renders these as colours; the legend below names them.
SCORE_BY_BASIS = {
    "dataset_class": 3,
    "siem_tagged": 3,
    "rule_group": 2,
    "model_cited": 1,
}

COLOURS = [
    {"color": "#8ec843", "score": 1, "label": "model-cited (validated)"},
    {"color": "#ffe766", "score": 2, "label": "rule-group fallback"},
    {"color": "#ff6666", "score": 3, "label": "grounded (dataset / SIEM tag)"},
]


def build_layer(
    entries: Iterable[tuple[str, str, str]],
    *,
    name: str,
    description: str,
) -> dict[str, Any]:
    """Build a Navigator layer from ``(technique_id, basis, comment)`` triples.

    A technique seen more than once keeps its strongest basis, so one
    grounded sighting is not diluted by later model-cited ones.
    """
    techniques: dict[str, dict[str, Any]] = {}
    for technique_id, basis, comment in entries:
        score = SCORE_BY_BASIS.get(basis, 1)
        existing = techniques.get(technique_id)
        if existing is None:
            techniques[technique_id] = {
                "techniqueID": technique_id,
                "score": score,
                "comment": comment,
                "enabled": True,
            }
        elif score > existing["score"]:
            existing["score"] = score
            existing["comment"] = comment

    return {
        "name": name,
        "versions": {"attack": "14", "navigator": "4.9.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": sorted(techniques.values(), key=lambda t: t["techniqueID"]),
        "gradient": {"colors": ["#ffffff", "#ff6666"], "minValue": 0, "maxValue": 3},
        "legendItems": COLOURS,
        "showTacticRowBackground": True,
        "sorting": 0,
        "hideDisabled": True,
        "metadata": [
            {"name": "generated_by", "value": "Heimdall-CLI"},
            {"name": "generated_at", "value": datetime.now(timezone.utc).isoformat()},
        ],
    }


def entries_from_alerts(alert_ids: list[str] | None) -> list[tuple[str, str, str]]:
    """Pull ATT&CK references out of stored alerts."""
    from src.config.settings import get_settings
    from src.mitre.mapping import map_wazuh_groups
    from src.wazuh.storage import AlertStore

    settings = get_settings()
    store = AlertStore(dsn=settings.postgres_dsn or "sqlite:///alerts.db")

    alerts = []
    if alert_ids:
        for alert_id in alert_ids:
            record = store.get(alert_id)
            if record is None:
                print(f"  (no alert {alert_id})", file=sys.stderr)
                continue
            alerts.append(record.to_alert() if hasattr(record, "to_alert") else record)
    else:
        alerts = store.recent(limit=200)

    entries: list[tuple[str, str, str]] = []
    for alert in alerts:
        label = alert.rule_description or alert.id
        for technique in alert.mitre_techniques or ():
            entries.append((str(technique).upper(), "siem_tagged", f"{alert.id}: {label}"))
        if not alert.mitre_techniques:
            fallback = map_wazuh_groups([alert.decoder or "", alert.location or ""])
            for technique in fallback.techniques:
                entries.append((technique, "rule_group", f"{alert.id}: {fallback.reason}"))
    return entries


def demo_entries() -> list[tuple[str, str, str]]:
    """A layer from the curated tables, for showing coverage without a database."""
    from src.mitre.mapping import CICIDS2017_MAPPING, NSLKDD_MAPPING

    entries: list[tuple[str, str, str]] = []
    for table, dataset in ((CICIDS2017_MAPPING, "CICIDS2017"), (NSLKDD_MAPPING, "NSL-KDD")):
        for attack_class, (_tactics, techniques) in table.items():
            for technique in techniques:
                entries.append((technique, "dataset_class", f"{dataset}: {attack_class}"))
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--alert", action="append", dest="alerts", help="alert id (repeatable)")
    parser.add_argument("--demo", action="store_true", help="layer of the curated mappings, no database needed")
    parser.add_argument("-o", "--out", default="results/attack_navigator_layer.json")
    args = parser.parse_args()

    if args.demo:
        entries = demo_entries()
        name = "Heimdall-CLI detector coverage"
        description = "Techniques the curated CICIDS2017 and NSL-KDD mappings can identify."
    else:
        entries = entries_from_alerts(args.alerts)
        scope = ", ".join(args.alerts) if args.alerts else "most recent 200 alerts"
        name = f"Heimdall-CLI run ({scope})"
        description = f"ATT&CK techniques referenced by {scope}."

    if not entries:
        print("no ATT&CK references found; nothing to export", file=sys.stderr)
        return 1

    layer = build_layer(entries, name=name, description=description)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(layer, indent=2))

    print(f"wrote {out}")
    print(f"  {len(layer['techniques'])} technique(s) from {len(entries)} reference(s)")
    print("  open at https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
