"""Volatility3 wrapper and fileless-malware finding helpers.

Volatility's JSON renderer produces a list of row dictionaries.  Some
plugins use nested rows, so this module flattens ``__children`` while keeping
the plugin-provided fields unchanged for analysts and callers.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

VOLATILITY_TIMEOUT_SECONDS = 5 * 60
STANDARD_PLUGINS = ("pslist", "netscan", "malfind", "modscan")
PLUGIN_NAMES = {
    "pslist": "windows.pslist.PsList",
    "netscan": "windows.netscan.NetScan",
    "malfind": "windows.malware.malfind.Malfind",
    "modscan": "windows.modscan.ModScan",
}


def _flatten_rows(rows: Iterable[object]) -> list[dict[str, Any]]:
    """Flatten Volatility JSON rows, excluding renderer-only children."""
    flattened: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        children = row.get("__children", [])
        flattened.append({key: value for key, value in row.items() if key != "__children"})
        if isinstance(children, list):
            flattened.extend(_flatten_rows(children))
    return flattened


def _first_value(row: dict[str, Any], *names: str) -> Any:
    """Return a column value without depending on Volatility column casing."""
    normalized = {str(key).lower().replace(" ", ""): value for key, value in row.items()}
    for name in names:
        value = normalized.get(name.lower().replace(" ", ""))
        if value is not None:
            return value
    return None


def parse_malfind(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract stable malfind fields from Volatility renderer rows.

    ``Hexdump`` is Volatility's normal column name.  ``Hex Dump`` is also
    accepted to support renderer/version differences and recorded fixtures.
    """
    findings: list[dict[str, Any]] = []
    for row in rows:
        pid = _first_value(row, "PID", "Process ID")
        process_name = _first_value(row, "Process", "Process Name", "Name")
        base_address = _first_value(row, "Start VPN", "Base", "Base Address", "Address")
        hex_dump = _first_value(row, "Hexdump", "Hex Dump", "Data")
        findings.append(
            {
                "pid": pid,
                "process_name": process_name,
                "base_address": base_address,
                "hex_dump": hex_dump or "",
                "protection": _first_value(row, "Protection", "Protect") or "",
                "raw": dict(row),
            }
        )
    return findings


UNSIGNED_MARKERS = frozenset({"false", "no", "unsigned", "not signed", "invalid"})


def _is_unsigned(value: Any) -> bool:
    """Return True only when a signature-status value explicitly says "unsigned"."""
    if value is None:
        return False
    if isinstance(value, bool):
        return not value
    return str(value).strip().lower() in UNSIGNED_MARKERS


def detect_fileless_indicators(
    malfind_rows: Iterable[dict[str, Any]], modscan_rows: Iterable[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Return suspicious injected-memory and unsigned-module indicators.

    An executable malfind region with bytes is treated as an injected section.
    Modules are flagged only when a signature-status column explicitly says
    they are unsigned; a missing path is not proof of an unsigned module.

    Note that ``windows.modscan.ModScan`` emits only Offset, Base, Size, Name,
    Path and File output -- Volatility3 does not verify Authenticode
    signatures.  The unsigned-module branch therefore fires only for rows a
    caller has enriched with a signature column from an external check.

    Because that leaves nothing to report on unmodified modscan output, a
    module with no backing path is reported separately as ``unbacked_module``.
    That is a genuine fileless indicator -- a legitimately loaded driver
    names its image file -- but it is deliberately *not* called "unsigned",
    because no signature was checked.
    """
    indicators: list[dict[str, Any]] = []
    for finding in parse_malfind(malfind_rows):
        if "execute" in str(finding["protection"]).lower() and finding["hex_dump"]:
            indicators.append(
                {
                    "indicator": "injected_section",
                    "pid": finding["pid"],
                    "process_name": finding["process_name"],
                    "base_address": finding["base_address"],
                    "hex_dump": finding["hex_dump"],
                }
            )

    for row in modscan_rows:
        name = _first_value(row, "Name", "Module Name")
        base_address = _first_value(row, "Base", "Base Address")
        path = _first_value(row, "Path", "File")
        signed = _first_value(row, "Signed", "Signature", "Signature Status")

        if _is_unsigned(signed):
            indicators.append(
                {
                    "indicator": "unsigned_module",
                    "name": name,
                    "base_address": base_address,
                    "path": path,
                    "signature": signed,
                }
            )
        elif name and not str(path or "").strip():
            # Volatility renders an unreadable column as null, so an absent
            # Path means the module names no image file on disk.
            indicators.append(
                {
                    "indicator": "unbacked_module",
                    "name": name,
                    "base_address": base_address,
                    "path": path,
                }
            )
    return indicators


class ForensicsClient:
    """Run Volatility3 plugins against one memory image."""

    def __init__(self, volatility_bin: str = "vol", timeout_seconds: float = VOLATILITY_TIMEOUT_SECONDS) -> None:
        self.volatility_bin = volatility_bin
        self.timeout_seconds = timeout_seconds

    def run_plugin(self, image_path: str | Path, plugin: str) -> list[dict[str, Any]]:
        """Run one plugin with Volatility's JSON renderer and return its rows.

        ``plugin`` may be a short alias from :data:`STANDARD_PLUGINS` or any
        fully-qualified Volatility plugin name, which is passed through as-is.

        ``subprocess.run(..., timeout=...)`` kills and waits for the
        Volatility child process before raising ``TimeoutExpired``.
        """
        image = Path(image_path)
        if not image.is_file():
            raise FileNotFoundError(f"Memory image not found: {image}")

        plugin_name = PLUGIN_NAMES.get(plugin, plugin)
        command = [self.volatility_bin, "-q", "-f", str(image), "-r", "json", plugin_name]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"Volatility plugin '{plugin}' timed out after {self.timeout_seconds:g} seconds; process killed"
            ) from exc
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Volatility executable not found: {self.volatility_bin}") from exc

        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            raise RuntimeError(f"Volatility plugin '{plugin}' failed (exit {completed.returncode}): {detail}")

        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Volatility plugin '{plugin}' returned invalid JSON") from exc
        if not isinstance(payload, list):
            raise ValueError(f"Volatility plugin '{plugin}' returned JSON that is not a row list")
        return _flatten_rows(payload)

    def run_standard_plugins(self, image_path: str | Path) -> dict[str, list[dict[str, Any]]]:
        """Run pslist, netscan, malfind, and modscan against ``image_path``."""
        return {plugin: self.run_plugin(image_path, plugin) for plugin in STANDARD_PLUGINS}

    @staticmethod
    def parse_malfind(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return parse_malfind(rows)

    @staticmethod
    def detect_fileless_indicators(
        malfind_rows: Iterable[dict[str, Any]], modscan_rows: Iterable[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        return detect_fileless_indicators(malfind_rows, modscan_rows)
