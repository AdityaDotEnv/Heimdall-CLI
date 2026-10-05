"""Entry point: ``python -m src.cli``."""

from __future__ import annotations

import argparse
import logging
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Heimdall analyst chat interface")
    parser.add_argument("--no-prompt-toolkit", action="store_true",
                        help="use the stdlib readline prompt instead")
    parser.add_argument("--history-turns", type=int, default=5,
                        help="how many turns to keep as LLM context")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(name)s: %(message)s")

    from src.cli.repl import ChatREPL

    return ChatREPL(
        history_turns=args.history_turns,
        use_prompt_toolkit=not args.no_prompt_toolkit,
    ).run()


if __name__ == "__main__":
    sys.exit(main())
