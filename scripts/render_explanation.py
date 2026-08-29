"""Pretty-print a SHAP/LIME explanation for the terminal.

Reads a ``ThreatClassification`` JSON document (e.g. the response body from
``POST /classify``, or a saved ``ThreatClassification.model_dump_json()``)
and renders its ``feature_attributions`` + ``explanation`` as a colour-coded
ASCII bar chart, consistent with the other ``scripts/run_*.py`` /
``scripts/*.py`` entry points.

Examples:
    # from a saved classification result
    python scripts/render_explanation.py results/classification.json

    # piping to a file / non-colour terminal
    python scripts/render_explanation.py results/classification.json --no-color > report.txt

    # from stdin, e.g. chained with curl against the inference service
    curl -s localhost:8000/classify -X POST -H 'content-type: application/json' \\
        -d @payload.json | python -c "import sys,json; print(json.load(sys.stdin)['classification'])" \\
        | python scripts/render_explanation.py -
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Running `python scripts/render_explanation.py` puts scripts/ on
# sys.path, not the repo root — same shim used by the other scripts/run_*.py.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> None:
    from src.models import ThreatClassification
    from src.xai.render import DEFAULT_BAR_WIDTH, print_explanation

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "classification_file",
        help="Path to a ThreatClassification JSON file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour output (for piping to a file or a non-colour terminal).",
    )
    parser.add_argument(
        "--bar-width",
        type=int,
        default=DEFAULT_BAR_WIDTH,
        help=f"Max ASCII bar length in characters (default: {DEFAULT_BAR_WIDTH}).",
    )
    parser.add_argument("--width", type=int, default=100, help="Panel width in columns (default: 100).")
    args = parser.parse_args()

    raw = sys.stdin.read() if args.classification_file == "-" else Path(args.classification_file).read_text()
    classification = ThreatClassification.model_validate(json.loads(raw))

    print_explanation(
        classification,
        color=not args.no_color,
        bar_width=args.bar_width,
        width=args.width,
    )


if __name__ == "__main__":
    main()
