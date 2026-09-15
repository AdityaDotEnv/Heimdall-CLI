import json
import subprocess

import pytest

from src.forensics.client import ForensicsClient, VOLATILITY_TIMEOUT_SECONDS, detect_fileless_indicators, parse_malfind


def _completed(payload: list[dict]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")


def test_run_plugin_returns_flattened_volatility_json_rows(monkeypatch):
    payload = [{"PID": 4, "ImageFileName": "System", "__children": [{"PID": 12, "ImageFileName": "smss.exe"}]}]
    called = {}

    def fake_run(command, **kwargs):
        called["command"] = command
        called["kwargs"] = kwargs
        return _completed(payload)

    monkeypatch.setattr(subprocess, "run", fake_run)
    rows = ForensicsClient(volatility_bin="vol").run_plugin("bad.raw", "pslist")

    assert rows == [{"PID": 4, "ImageFileName": "System"}, {"PID": 12, "ImageFileName": "smss.exe"}]
    assert called["command"] == ["vol", "-q", "-f", "bad.raw", "-r", "json", "windows.pslist.PsList"]
    assert called["kwargs"]["timeout"] == VOLATILITY_TIMEOUT_SECONDS


def test_malfind_parser_extracts_required_fields():
    rows = [{"PID": 4242, "Process": "evil.exe", "Start VPN": "0x7ff60000", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a 90 00"}]

    finding = parse_malfind(rows)[0]

    assert finding["pid"] == 4242
    assert finding["process_name"] == "evil.exe"
    assert finding["base_address"] == "0x7ff60000"
    assert finding["hex_dump"] == "4d 5a 90 00"


def test_timeout_raises_clear_timeout_error(monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(TimeoutError, match="timed out after 300 seconds; process killed"):
        ForensicsClient().run_plugin("bad.raw", "netscan")


def test_fileless_detection_flags_injected_sections_and_unsigned_modules():
    indicators = detect_fileless_indicators(
        [{"PID": 7, "Process": "evil.exe", "Start VPN": "0x1000", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "90 90 cc"}],
        [{"Name": "rogue.sys", "Base": "0xfffff800", "Path": "C:\\Temp\\rogue.sys", "Signed": False}],
    )

    assert indicators == [
        {"indicator": "injected_section", "pid": 7, "process_name": "evil.exe", "base_address": "0x1000", "hex_dump": "90 90 cc"},
        {"indicator": "unsigned_module", "name": "rogue.sys", "base_address": "0xfffff800", "path": "C:\\Temp\\rogue.sys", "signature": False},
    ]
