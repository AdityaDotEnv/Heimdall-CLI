"""Streaming disk-image evidence extraction.

Native forensic bindings are optional at import time.  Install the ``Disk
forensics`` dependencies in :file:`requirements.txt` before analysing an
image.  The module never materialises an image: only selected SQLite databases
and registry hives are copied to a temporary file, in bounded chunks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sqlite3
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field, is_dataclass
from pathlib import Path
from typing import Any, Protocol

CHUNK_SIZE = 1024 * 1024
DEFAULT_ENTRY_CAP = 500_000
LOG = logging.getLogger(__name__)


@dataclass
class DeletedFileEntry:
    path: str
    size: int
    deleted_time: int | None
    source_partition: str
    md5: str | None = None
    inode: int | None = None
    recovered_content_path: str | None = None


@dataclass
class BrowserHistoryEntry:
    url: str
    title: str | None
    visited_time: int | None
    browser: str
    profile_path: str
    source_partition: str


@dataclass
class RecentFileEntry:
    path: str
    target_path: str | None
    accessed_time: int | None
    source_partition: str
    source: str


@dataclass
class UsbArtifactEntry:
    device_id: str
    friendly_name: str | None
    first_seen: str | None
    last_seen: str | None
    registry_key: str
    source_partition: str


@dataclass
class RegistryFinding:
    hive: str
    key_path: str
    value_name: str | None
    value_data: str | None
    category: str
    source_partition: str


@dataclass
class DiskForensicResult:
    image_path: str
    image_size_bytes: int
    deleted_files: list[DeletedFileEntry] = field(default_factory=list)
    browser_history: list[BrowserHistoryEntry] = field(default_factory=list)
    recent_files: list[RecentFileEntry] = field(default_factory=list)
    usb_artifacts: list[UsbArtifactEntry] = field(default_factory=list)
    registry_findings: list[RegistryFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    analysis_duration_sec: float = 0.0


class _ReadableFile(Protocol):
    info: Any
    def read_random(self, offset: int, size: int) -> bytes: ...


@dataclass
class FileRecord:
    """TSK entry plus stable metadata.  Deliberately does not hold file bytes."""

    path: str
    name: str
    size: int
    atime: int | None
    mtime: int | None
    deleted: bool
    source_partition: str
    inode: int | None
    file: _ReadableFile


def _raw_tsk_image(path: Path, tsk: Any) -> Any:
    """Create a pytsk3 external image adapter without an import-time binding."""
    base = tsk.Img_Info

    class RawTskImage(base):
        def __init__(self) -> None:
            self._handle = path.open("rb")
            self._size = path.stat().st_size
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def read(self, offset: int, size: int) -> bytes:
            self._handle.seek(offset)
            return self._handle.read(size)

        def get_size(self) -> int:
            return self._size

        def close(self) -> None:
            self._handle.close()

    return RawTskImage()


def _ewf_tsk_image(path: Path, tsk: Any, ewf: Any) -> Any:
    base = tsk.Img_Info

    class EwfTskImage(base):
        def __init__(self) -> None:
            self._handle = ewf.handle()
            self._handle.open(ewf.glob(str(path)))
            super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

        def read(self, offset: int, size: int) -> bytes:
            return self._handle.read_buffer_at_offset(size, offset)

        def get_size(self) -> int:
            return self._handle.get_media_size()

        def close(self) -> None:
            self._handle.close()

    return EwfTskImage()


class ForensicImage:
    """Opened image and filesystem iterator.  ``errors`` is extractor-owned."""

    def __init__(self, image_path: str | Path, *, chunk_size: int = CHUNK_SIZE) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self.path = Path(image_path)
        self.chunk_size = chunk_size
        self.errors: list[str] = []
        self._image: Any | None = None
        self._tsk: Any | None = None

    @property
    def size(self) -> int:
        return self.path.stat().st_size

    def open(self) -> "ForensicImage":
        try:
            import pytsk3
        except ImportError as exc:
            raise RuntimeError("pytsk3 is required; run ./setup_env.sh") from exc
        self._tsk = pytsk3
        if _is_ewf(self.path):
            try:
                import pyewf
            except ImportError as exc:
                raise RuntimeError("pyewf is required for E01 images; run ./setup_env.sh") from exc
            self._image = _ewf_tsk_image(self.path, pytsk3, pyewf)
        else:
            self._image = _raw_tsk_image(self.path, pytsk3)
        return self

    def close(self) -> None:
        if self._image is not None:
            self._image.close()
            self._image = None

    def __enter__(self) -> "ForensicImage":
        return self.open()

    def __exit__(self, *_: object) -> None:
        self.close()

    def iter_files(self) -> Iterator[FileRecord]:
        if self._image is None or self._tsk is None:
            raise RuntimeError("image is not open")
        try:
            yield from self._iter_partitions()
        except Exception as exc:
            self.errors.append(f"filesystem walk: {exc}")

    def _iter_partitions(self) -> Iterator[FileRecord]:
        assert self._image is not None and self._tsk is not None
        candidates: list[tuple[int, str]] = [(0, "image")]
        try:
            volume = self._tsk.Volume_Info(self._image)
            candidates = [
                (part.start * volume.info.block_size, f"partition-{part.addr}")
                for part in volume
                if part.len and part.flags & self._tsk.TSK_VS_PART_FLAG_ALLOC
            ]
        except Exception:
            pass
        opened = False
        for offset, partition in candidates:
            try:
                fs = self._tsk.FS_Info(self._image, offset=offset)
                opened = True
                LOG.info("filesystem found: %s", partition)
                yield from self._walk(fs, "/", partition, set())
            except Exception as exc:
                self.errors.append(f"{partition}: {exc}")
        if not opened:
            raise RuntimeError("no supported filesystem found")

    def _walk(self, fs: Any, directory: str, partition: str, visited: set[int]) -> Iterator[FileRecord]:
        assert self._tsk is not None
        for entry in fs.open_dir(path=directory):
            name = _text(getattr(entry.info.name, "name", b""))
            meta = getattr(entry.info, "meta", None)
            if name in {".", ".."} or meta is None:
                continue
            path = f"{directory.rstrip('/')}/{name}"
            inode = _nullable_int(getattr(meta, "addr", None))
            is_dir = getattr(meta, "type", None) == self._tsk.TSK_FS_META_TYPE_DIR
            if is_dir:
                if inode is not None and inode in visited:
                    continue
                if inode is not None:
                    visited.add(inode)
                try:
                    yield from self._walk(fs, path, partition, visited)
                except Exception as exc:
                    self.errors.append(f"walk {path}: {exc}")
                continue
            flags = int(getattr(meta, "flags", 0) or 0)
            name_flags = int(getattr(entry.info.name, "flags", 0) or 0)
            yield FileRecord(path, name, int(getattr(meta, "size", 0) or 0), _nullable_int(getattr(meta, "atime", None)), _nullable_int(getattr(meta, "mtime", None)), bool(flags & self._tsk.TSK_FS_META_FLAG_UNALLOC or name_flags & self._tsk.TSK_FS_NAME_FLAG_UNALLOC), partition, inode, entry)

    def materialize(self, record: FileRecord) -> Path:
        """Copy one evidence file to a named temporary file in fixed chunks."""
        suffix = Path(record.name).suffix
        output = tempfile.NamedTemporaryFile(prefix="heimdall-forensics-", suffix=suffix, delete=False)
        output_path = Path(output.name)
        try:
            with output:
                for offset in range(0, record.size, self.chunk_size):
                    block = record.file.read_random(offset, min(self.chunk_size, record.size - offset))
                    if not block:
                        break
                    output.write(block)
            return output_path
        except Exception:
            output_path.unlink(missing_ok=True)
            raise


def extract_deleted_files(img: ForensicImage, *, recover_content: bool = False) -> Iterator[DeletedFileEntry]:
    """Yield deleted metadata. Content hashing is opt-in and chunked."""
    for record in img.iter_files():
        if not record.deleted:
            continue
        digest = None
        recovered_path = None
        if recover_content:
            output_path: Path | None = None
            try:
                hasher = hashlib.md5()
                recovery_dir = img.path.with_suffix(img.path.suffix + ".recovered")
                recovery_dir.mkdir(exist_ok=True)
                output_path = recovery_dir / f"{record.inode or 'unknown'}-{Path(record.name).name}"
                suffix = 1
                while output_path.exists():
                    output_path = recovery_dir / f"{record.inode or 'unknown'}-{suffix}-{Path(record.name).name}"
                    suffix += 1
                with output_path.open("xb") as output:
                    for offset in range(0, record.size, img.chunk_size):
                        block = record.file.read_random(offset, min(img.chunk_size, record.size - offset))
                        hasher.update(block)
                        output.write(block)
                digest = hasher.hexdigest()
                recovered_path = str(output_path)
            except Exception as exc:
                if output_path is not None:
                    output_path.unlink(missing_ok=True)
                img.errors.append(f"recover {record.path}: {exc}")
        yield DeletedFileEntry(record.path, record.size, record.mtime, record.source_partition, digest, record.inode, recovered_path)


def extract_browser_history(img: ForensicImage) -> Iterator[BrowserHistoryEntry]:
    for record in img.iter_files():
        lower_path = record.path.lower()
        browser = "firefox" if record.name.lower() == "places.sqlite" else "edge" if "microsoft/edge" in lower_path or "microsoft\\edge" in lower_path else "chrome"
        if record.deleted or record.name.lower() not in {"history", "places.sqlite"}:
            continue
        db_path: Path | None = None
        try:
            db_path = img.materialize(record)
            with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as db:
                query = "SELECT url, title, last_visit_date FROM moz_places" if browser == "firefox" else "SELECT url, title, last_visit_time FROM urls"
                for url, title, visited in db.execute(query):
                    yield BrowserHistoryEntry(str(url), str(title) if title is not None else None, _nullable_int(visited), browser, record.path, record.source_partition)
        except Exception as exc:
            img.errors.append(f"browser history {record.path}: {exc}")
        finally:
            if db_path:
                db_path.unlink(missing_ok=True)


def extract_recent_files(img: ForensicImage) -> Iterator[RecentFileEntry]:
    for record in img.iter_files():
        if record.deleted or not (record.name.lower().endswith(".lnk") and "/recent/" in record.path.lower()):
            continue
        target = None
        temp: Path | None = None
        try:
            from LnkParse3.lnk_file import LnkFile
            temp = img.materialize(record)
            lnk = LnkFile(str(temp))
            target = getattr(getattr(lnk, "lnk_information", None), "local_base_path", None)
        except ImportError:
            img.errors.append("recent files: LnkParse3 is not installed")
        except Exception as exc:
            img.errors.append(f"recent file {record.path}: {exc}")
        finally:
            if temp:
                temp.unlink(missing_ok=True)
        yield RecentFileEntry(record.path, str(target) if target else None, record.atime, record.source_partition, "lnk")


def extract_usb_artifacts(img: ForensicImage) -> Iterator[UsbArtifactEntry]:
    for record in img.iter_files():
        if record.deleted or record.name.lower() != "system":
            continue
        hive_path: Path | None = None
        try:
            from regipy.registry import RegistryHive
            hive_path = img.materialize(record)
            hive = RegistryHive(hive_path)
            for key_base in ("ControlSet001\\Enum\\USBSTOR", "ControlSet002\\Enum\\USBSTOR", "CurrentControlSet\\Enum\\USBSTOR"):
                try:
                    key = hive.get_key(key_base)
                    for device in key.iter_subkeys():
                        yield UsbArtifactEntry(device.name, None, None, None, f"{key_base}\\{device.name}", record.source_partition)
                except Exception:
                    continue
        except ImportError:
            img.errors.append("USB artifacts: regipy is not installed")
        except Exception as exc:
            img.errors.append(f"USB hive {record.path}: {exc}")
        finally:
            if hive_path:
                hive_path.unlink(missing_ok=True)


def extract_registry_findings(img: ForensicImage) -> Iterator[RegistryFinding]:
    targets = {"system", "software", "ntuser.dat"}
    interesting = (("SOFTWARE", "Microsoft\\Windows\\CurrentVersion\\Run", "run_key"), ("SOFTWARE", "Microsoft\\Windows\\CurrentVersion\\Uninstall", "installed_software"), ("NTUSER.DAT", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "run_key"))
    for record in img.iter_files():
        if record.deleted or record.name.lower() not in targets:
            continue
        hive_path: Path | None = None
        try:
            from regipy.registry import RegistryHive
            hive_path = img.materialize(record)
            hive = RegistryHive(hive_path)
            for expected_hive, key_path, category in interesting:
                if record.name.upper() != expected_hive:
                    continue
                try:
                    key = hive.get_key(key_path)
                    for value in key.iter_values():
                        yield RegistryFinding(record.name, key_path, value.name, str(value.value), category, record.source_partition)
                except Exception:
                    continue
        except ImportError:
            img.errors.append("registry findings: regipy is not installed")
        except Exception as exc:
            img.errors.append(f"registry hive {record.path}: {exc}")
        finally:
            if hive_path:
                hive_path.unlink(missing_ok=True)


def _collect(items: Iterable[Any], cap: int, label: str, result: DiskForensicResult, sidecar: Path) -> list[Any]:
    collected: list[Any] = []
    sidecar_handle = None
    try:
        for item in items:
            if len(collected) < cap:
                collected.append(item)
            else:
                if sidecar_handle is None:
                    sidecar_handle = sidecar.open("a", encoding="utf-8")
                    result.errors.append(f"{label} exceeded cap {cap}; remaining entries written to {sidecar}")
                sidecar_handle.write(json.dumps(asdict(item), default=str) + "\n")
    finally:
        if sidecar_handle:
            sidecar_handle.close()
    return collected


def analyze(image_path: str | Path, *, recover_content: bool = False, max_memory_mb: int = 500, entry_cap: int = DEFAULT_ENTRY_CAP) -> DiskForensicResult:
    """Analyze an E01/raw/dd image. ``max_memory_mb`` bounds materialisation policy.

    Filesystem iteration and recovery use 1 MiB reads. Result lists are capped;
    excess evidence is written to a JSONL sidecar beside the image.
    """
    if max_memory_mb <= 0 or entry_cap <= 0:
        raise ValueError("max_memory_mb and entry_cap must be positive")
    path = Path(image_path)
    started = time.monotonic()
    try:
        image_size = path.stat().st_size
    except OSError as exc:
        return DiskForensicResult(str(path), 0, errors=[f"image: {exc}"], analysis_duration_sec=round(time.monotonic() - started, 6))
    result = DiskForensicResult(str(path), image_size)
    sidecar = path.with_suffix(path.suffix + ".forensics.jsonl")
    try:
        with ForensicImage(path, chunk_size=min(CHUNK_SIZE, max_memory_mb * 1024 * 1024)) as img:
            result.deleted_files = _collect(extract_deleted_files(img, recover_content=recover_content), entry_cap, "deleted_files", result, sidecar)
            result.browser_history = _collect(extract_browser_history(img), entry_cap, "browser_history", result, sidecar)
            result.recent_files = _collect(extract_recent_files(img), entry_cap, "recent_files", result, sidecar)
            result.usb_artifacts = _collect(extract_usb_artifacts(img), entry_cap, "usb_artifacts", result, sidecar)
            result.registry_findings = _collect(extract_registry_findings(img), entry_cap, "registry_findings", result, sidecar)
            result.errors.extend(img.errors)
    except Exception as exc:
        result.errors.append(f"analysis: {exc}")
    result.analysis_duration_sec = round(time.monotonic() - started, 6)
    return result


def _is_ewf(path: Path) -> bool:
    if path.suffix.lower() in {".e01", ".ex01"}:
        return True
    with path.open("rb") as handle:
        return handle.read(8).startswith(b"EVF")


def _text(value: bytes | str) -> str:
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)


def _nullable_int(value: Any) -> int | None:
    return int(value) if value is not None else None


class _Encoder(json.JSONEncoder):
    def default(self, value: Any) -> Any:
        if is_dataclass(value):
            return asdict(value)
        if isinstance(value, Path):
            return str(value)
        return super().default(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Streaming disk image forensic analysis")
    subparsers = parser.add_subparsers(dest="command", required=True)
    command = subparsers.add_parser("analyze")
    command.add_argument("image_path")
    command.add_argument("--output", type=Path)
    command.add_argument("--recover-content", action="store_true")
    command.add_argument("--max-memory-mb", type=int, default=500)
    command.add_argument("--entry-cap", type=int, default=DEFAULT_ENTRY_CAP)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    result = analyze(args.image_path, recover_content=args.recover_content, max_memory_mb=args.max_memory_mb, entry_cap=args.entry_cap)
    payload = json.dumps(result, cls=_Encoder, indent=2)
    if args.output:
        args.output.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0 if not result.errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
