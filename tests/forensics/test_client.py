import json
import subprocess

import pytest

from src.forensics.client import ForensicsClient, VOLATILITY_TIMEOUT_SECONDS, detect_fileless_indicators, parse_malfind


def _completed(payload: list[dict]) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=json.dumps(payload), stderr="")


@pytest.fixture
def image(tmp_path):
    """A stand-in memory image; run_plugin requires the path to exist."""
    path = tmp_path / "bad.raw"
    path.write_bytes(b"\x00" * 16)
    return path


def test_run_plugin_returns_flattened_volatility_json_rows(monkeypatch, image):
    payload = [{"PID": 4, "ImageFileName": "System", "__children": [{"PID": 12, "ImageFileName": "smss.exe"}]}]
    called = {}

    def fake_run(command, **kwargs):
        called["command"] = command
        called["kwargs"] = kwargs
        return _completed(payload)

    monkeypatch.setattr(subprocess, "run", fake_run)
    rows = ForensicsClient(volatility_bin="vol").run_plugin(image, "pslist")

    assert rows == [{"PID": 4, "ImageFileName": "System"}, {"PID": 12, "ImageFileName": "smss.exe"}]
    assert called["command"] == ["vol", "-q", "-f", str(image), "-r", "json", "windows.pslist.PsList"]
    assert called["kwargs"]["timeout"] == VOLATILITY_TIMEOUT_SECONDS


def test_malfind_parser_extracts_required_fields():
    rows = [{"PID": 4242, "Process": "evil.exe", "Start VPN": "0x7ff60000", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a 90 00"}]

    finding = parse_malfind(rows)[0]

    assert finding["pid"] == 4242
    assert finding["process_name"] == "evil.exe"
    assert finding["base_address"] == "0x7ff60000"
    assert finding["hex_dump"] == "4d 5a 90 00"


def test_timeout_raises_clear_timeout_error(monkeypatch, image):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(TimeoutError, match="timed out after 300 seconds; process killed"):
        ForensicsClient().run_plugin(image, "netscan")


def test_fileless_detection_flags_injected_sections_and_unsigned_modules():
    indicators = detect_fileless_indicators(
        [{"PID": 7, "Process": "evil.exe", "Start VPN": "0x1000", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "90 90 cc"}],
        [{"Name": "rogue.sys", "Base": "0xfffff800", "Path": "C:\\Temp\\rogue.sys", "Signed": False}],
    )

    assert indicators == [
        {"indicator": "injected_section", "pid": 7, "process_name": "evil.exe", "base_address": "0x1000", "hex_dump": "90 90 cc"},
        {"indicator": "unsigned_module", "name": "rogue.sys", "base_address": "0xfffff800", "path": "C:\\Temp\\rogue.sys", "signature": False},
    ]


def test_run_plugin_rejects_missing_image_before_launching_volatility(monkeypatch, tmp_path):
    def fail_run(*args, **kwargs):  # pragma: no cover - must not be reached
        raise AssertionError("Volatility should not be launched for a missing image")

    monkeypatch.setattr(subprocess, "run", fail_run)

    with pytest.raises(FileNotFoundError, match="Memory image not found"):
        ForensicsClient().run_plugin(tmp_path / "absent.raw", "pslist")


def test_malfind_alias_uses_non_deprecated_plugin_path(monkeypatch, image):
    called = {}

    def fake_run(command, **kwargs):
        called["command"] = command
        return _completed([])

    monkeypatch.setattr(subprocess, "run", fake_run)
    ForensicsClient(volatility_bin="vol").run_plugin(image, "malfind")

    assert called["command"][-1] == "windows.malware.malfind.Malfind"


def test_path_backed_module_without_a_signature_column_is_not_flagged():
    """Real modscan rows carry no signature column, so a normal driver stays quiet."""
    indicators = detect_fileless_indicators(
        [],
        [{"Offset": "0x1", "Base": "0xfffff800", "Size": "0x1000", "Name": "ok.sys",
          "Path": "C:\\Windows\\System32\\drivers\\ok.sys"}],
    )

    assert indicators == []


def test_module_with_no_backing_path_is_flagged_unbacked_not_unsigned():
    """Volatility renders an unreadable Path as null; that is the real signal."""
    indicators = detect_fileless_indicators(
        [],
        [{"Offset": "0x1", "Base": "0xfffff800", "Size": "0x1000", "Name": "rogue.sys", "Path": None}],
    )

    assert indicators == [
        {"indicator": "unbacked_module", "name": "rogue.sys", "base_address": "0xfffff800", "path": None}
    ]
