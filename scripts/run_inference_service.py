"""Native runner for the model-serving inference API.

Thin wrapper around uvicorn so running the inference service natively
(outside Docker) is a single command, consistent with the other
scripts/run_*.py entry points.

Examples:
    # default: 0.0.0.0:8000, models read from ./models
    python scripts/run_inference_service.py

    # custom port, reload on code changes (dev only)
    python scripts/run_inference_service.py --port 8001 --reload

    # point at a different models directory
    MODELS_DIR=/mnt/trained-models python scripts/run_inference_service.py
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Running `python scripts/run_inference_service.py` puts scripts/ on
# sys.path, not the repo root — same shim used by the other scripts/run_*.py.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> None:
    import uvicorn

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true", help="auto-reload on code changes (dev only)")
    parser.add_argument("--log-level", default="info")
    args = parser.parse_args()

    uvicorn.run(
        "src.api.inference_service:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=args.log_level,
    )


if __name__ == "__main__":
    main()
