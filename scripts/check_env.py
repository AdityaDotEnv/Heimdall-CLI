#!/usr/bin/env python3
"""
check_env.py

Validates that the local development environment is ready to run the agent
natively (no Docker required). Checks:

  1. Python version (must be 3.11.x, pinned via pyenv)
  2. Required binaries are on PATH (ollama, volatility3 / vol)
  3. Reachability of the Wazuh API
  4. Reachability of the Ollama host
  5. Presence of a .env file with the required variables set

Prints a clear PASS/FAIL line per check and exits non-zero if any required
check fails. Optional checks (e.g. Docker) are reported but never fail the
run, since Docker is intentionally not a hard dependency of this project.

Usage:
    python scripts/check_env.py
    python scripts/check_env.py --env-file .env
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

REQUIRED_PYTHON = (3, 11)

REQUIRED_ENV_VARS = [
    "WAZUH_API_URL",
    "WAZUH_API_USER",
    "WAZUH_API_PASSWORD",
    "OLLAMA_HOST",
    "OLLAMA_MODEL",
    "POSTGRES_DSN",
]

REQUIRED_BINARIES = {
    "ollama": "Install from https://ollama.com/download",
    "vol": "Install volatility3 with `pip install volatility3` (binary is `vol`)",
}

OPTIONAL_BINARIES = {
    "docker": "Optional — only needed if you choose the Docker Compose path",
    "autopsy-cli": "Optional — required only for Autopsy-based forensic workflows",
    "tshark": "Optional — required only for the network capture layer (src/network). Install with `sudo apt install tshark`",
}


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    required: bool = True


@dataclass
class Report:
    results: list[CheckResult] = field(default_factory=list)

    def add(self, result: CheckResult) -> None:
        self.results.append(result)

    @property
    def failed_required(self) -> list[CheckResult]:
        return [r for r in self.results if r.required and not r.passed]


def _print_result(result: CheckResult) -> None:
    if result.passed:
        status = "PASS"
    elif result.required:
        status = "FAIL"
    else:
        status = "WARN"
    print(f"  [{status}] {result.name} — {result.detail}")


def check_python_version() -> CheckResult:
    major, minor = sys.version_info[:2]
    ok = (major, minor) == REQUIRED_PYTHON
    detail = f"found {major}.{minor}, expected {REQUIRED_PYTHON[0]}.{REQUIRED_PYTHON[1]}.x (pyenv-pinned)"
    return CheckResult("Python version", ok, detail)


def check_binary(name: str, hint: str, required: bool) -> CheckResult:
    path = shutil.which(name)
    if path:
        return CheckResult(f"binary: {name}", True, f"found at {path}", required)
    return CheckResult(f"binary: {name}", False, f"not found on PATH. {hint}", required)


def load_dotenv(path: str) -> dict[str, str]:
    """Minimal .env parser — avoids adding python-dotenv as a hard dependency
    just for this validation script."""
    values: dict[str, str] = {}
    if not os.path.exists(path):
        return values
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            values[key.strip()] = val.strip().strip('"').strip("'")
    return values


def check_env_file(env_file: str) -> tuple[CheckResult, dict[str, str]]:
    exists = os.path.exists(env_file)
    values = load_dotenv(env_file) if exists else {}
    detail = f"{env_file} found" if exists else f"{env_file} not found — copy .env.example to {env_file}"
    return CheckResult(".env file present", exists, detail), values


def check_required_vars(values: dict[str, str]) -> list[CheckResult]:
    results = []
    merged = {**values, **os.environ}
    for var in REQUIRED_ENV_VARS:
        present = bool(merged.get(var))
        detail = "set" if present else "missing — add it to your .env file"
        results.append(CheckResult(f"env var: {var}", present, detail))
    return results, merged


def check_wazuh_reachable(base_url: str, verify_tls: bool, retries: int = 3, retry_wait: float = 5.0) -> CheckResult:
    if not base_url:
        return CheckResult("Wazuh API reachable", False, "WAZUH_API_URL not set, skipping")

    import ssl
    import time

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(base_url, method="GET")
            urllib.request.urlopen(req, timeout=15, context=ctx)
            return CheckResult("Wazuh API reachable", True, f"responded at {base_url}")
        except urllib.error.HTTPError:
            # Any HTTP response (even 401/403) means the host is reachable.
            return CheckResult("Wazuh API reachable", True, f"responded at {base_url} (auth not checked here)")
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            # wazuh-manager's systemd unit is Type=forking, so it can report
            # ActiveState=active — and even accept the TCP connection — a few
            # seconds before wazuh-apid has finished setting up its TLS
            # context, which shows up here as a handshake timeout rather than
            # a connection refusal. Retry a few times before failing so a
            # `check_env.py` run right after `systemctl start wazuh-manager`
            # doesn't report a false negative.
            if attempt < retries:
                time.sleep(retry_wait)

    return CheckResult("Wazuh API reachable", False, f"could not connect to {base_url}: {last_exc}")


def check_ollama_reachable(host: str) -> CheckResult:
    if not host:
        return CheckResult("Ollama reachable", False, "OLLAMA_HOST not set, skipping")
    try:
        url = host.rstrip("/") + "/api/tags"
        with urllib.request.urlopen(url, timeout=5) as resp:
            resp.read(1)
        return CheckResult("Ollama reachable", True, f"responded at {host}")
    except Exception as exc:  # noqa: BLE001
        return CheckResult("Ollama reachable", False, f"could not connect to {host}: {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate the native dev environment")
    parser.add_argument("--env-file", default=".env", help="Path to the .env file (default: .env)")
    parser.add_argument("--skip-network", action="store_true", help="Skip Wazuh/Ollama reachability checks")
    args = parser.parse_args()

    report = Report()

    print("== Python ==")
    r = check_python_version()
    report.add(r)
    _print_result(r)

    print("\n== Required binaries ==")
    for name, hint in REQUIRED_BINARIES.items():
        r = check_binary(name, hint, required=True)
        report.add(r)
        _print_result(r)

    print("\n== Optional binaries ==")
    for name, hint in OPTIONAL_BINARIES.items():
        r = check_binary(name, hint, required=False)
        report.add(r)
        _print_result(r)

    print("\n== .env configuration ==")
    env_result, env_values = check_env_file(args.env_file)
    report.add(env_result)
    _print_result(env_result)

    var_results, merged_env = check_required_vars(env_values)
    for r in var_results:
        report.add(r)
        _print_result(r)

    if not args.skip_network:
        print("\n== Service reachability ==")
        wazuh_result = check_wazuh_reachable(
            merged_env.get("WAZUH_API_URL", ""),
            merged_env.get("WAZUH_VERIFY_TLS", "false").lower() == "true",
        )
        report.add(wazuh_result)
        _print_result(wazuh_result)

        ollama_result = check_ollama_reachable(merged_env.get("OLLAMA_HOST", ""))
        report.add(ollama_result)
        _print_result(ollama_result)

    print()
    failed = report.failed_required
    if failed:
        print(f"RESULT: FAIL ({len(failed)} required check(s) failed)")
        return 1

    print("RESULT: PASS — environment is ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
