import tracemalloc
import sqlite3
from pathlib import Path

import pytest

from src.forensics.disk import DiskForensicsClient, RawImage
from src.models import DiskForensicResult


class _Reader:
    def close(self):
        pass


def _entry(path: str, *, deleted: bool = False) -> dict:
    return {
        "path": path,
        "name": Path(path).name,
        "size": 42,
        "atime": 100,
        "mtime": 200,
        "deleted": deleted,
        "entry": object(),
    }


def test_extractors_populate_every_disk_forensic_result_field(monkeypatch):
    client = DiskForensicsClient()
    entries = [
        _entry("/Users/a/deleted.txt", deleted=True),
        _entry("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
        _entry("/Users/a/AppData/Roaming/Microsoft/Windows/Recent/report.lnk"),
        _entry("/Windows/System32/config/SYSTEM"),
    ]
    monkeypatch.setattr(client, "open_image", lambda _: _Reader())
    monkeypatch.setattr(client, "_open_filesystem", lambda *_: object())
    monkeypatch.setattr(client, "_walk_files", lambda _: iter(entries))
    monkeypatch.setattr(client, "_read_browser_database", lambda entry: [{"url": "https://evil.test"}])
    monkeypatch.setattr(client, "_read_usb_hive", lambda entry: [{"registry_key": "USBSTOR\\Disk&Ven"}])

    result = client.analyze("challenge.dd")

    assert isinstance(result, DiskForensicResult)
    assert result.deleted_files == [{"path": "/Users/a/deleted.txt", "name": "deleted.txt", "size": 42, "atime": 100, "mtime": 200, "deleted": True}]
    assert result.browser_history == [{"url": "https://evil.test"}]
    assert result.recently_accessed_files[0]["path"].endswith("report.lnk")
    assert result.usb_artifacts == [{"registry_key": "USBSTOR\\Disk&Ven"}]


def test_deleted_and_recent_extractors_do_not_expose_tsk_entry():
    client = DiskForensicsClient()
    deleted = _entry("/deleted.bin", deleted=True)
    recent = _entry("/Users/a/Recent/example.lnk")

    assert client.extract_deleted_files([deleted]) == [{"path": "/deleted.bin", "name": "deleted.bin", "size": 42, "atime": 100, "mtime": 200, "deleted": True}]
    assert "entry" not in client.extract_recently_accessed_files([recent])[0]


def test_browser_and_usb_extractors_select_expected_evidence(monkeypatch):
    client = DiskForensicsClient()
    history = _entry("/Users/a/History")
    system = _entry("/Windows/System32/config/SYSTEM")
    monkeypatch.setattr(client, "_read_browser_database", lambda entry: [{"source": entry["path"]}])
    monkeypatch.setattr(client, "_read_usb_hive", lambda entry: [{"source": entry["path"]}])

    assert client.extract_browser_history([history, _entry("/History", deleted=True)]) == [{"source": "/Users/a/History"}]
    assert client.extract_usb_artifacts([system]) == [{"source": "/Windows/System32/config/SYSTEM"}]


def test_browser_history_extractor_reads_chrome_sqlite_database(tmp_path):
    database = tmp_path / "History"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE urls (url TEXT, title TEXT, last_visit_time INTEGER)")
        connection.execute("INSERT INTO urls VALUES ('https://example.test', 'Example', 123)")
    contents = database.read_bytes()

    class FakeTskFile:
        def read_random(self, offset, size):
            return contents[offset : offset + size]

    entry = _entry("/Users/a/AppData/Local/Google/Chrome/User Data/Default/History")
    entry.update({"size": len(contents), "entry": FakeTskFile()})

    assert DiskForensicsClient(chunk_size=32).extract_browser_history([entry]) == [
        {"source": entry["path"], "url": "https://example.test", "title": "Example", "last_visit": 123}
    ]


def test_raw_image_streams_sparse_21_gib_image_in_bounded_chunks(tmp_path):
    image_path = tmp_path / "large.dd"
    image_path.touch()
    with image_path.open("r+b") as image_file:
        image_file.truncate(21 * 1024**3)
    reader = RawImage(image_path)
    try:
        tracemalloc.start()
        first_chunk = next(reader.iter_chunks(64 * 1024))
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    finally:
        reader.close()

    assert image_path.stat().st_size == 21 * 1024**3
    assert len(first_chunk) == 64 * 1024
    assert peak < 2 * 1024 * 1024


@pytest.mark.parametrize("suffix", [".raw", ".dd", ".img"])
def test_open_image_supports_raw_formats(tmp_path, suffix):
    path = tmp_path / f"sample{suffix}"
    path.write_bytes(b"disk")
    reader = DiskForensicsClient().open_image(path)
    try:
        assert list(reader.iter_chunks(2)) == [b"di", b"sk"]
    finally:
        reader.close()


def test_open_image_rejects_unknown_format(tmp_path):
    path = tmp_path / "sample.iso"
    path.write_bytes(b"disk")
    with pytest.raises(ValueError, match="unsupported disk image"):
        DiskForensicsClient().open_image(path)


def test_open_image_selects_ewf_reader(monkeypatch, tmp_path):
    image_path = tmp_path / "challenge.E01"
    image_path.touch()

    class FakeEwfImage:
        def __init__(self, path):
            self.path = path

    monkeypatch.setattr("src.forensics.disk.EwfImage", FakeEwfImage)

    assert isinstance(DiskForensicsClient().open_image(image_path), FakeEwfImage)
