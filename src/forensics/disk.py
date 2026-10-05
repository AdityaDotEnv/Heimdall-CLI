"""Streaming disk-image forensic extraction using libewf and The Sleuth Kit.

The image is never read into one bytes object.  Raw images are read through
``RawImage.iter_chunks``; E01 images are read through libewf at an offset.
pytsk3 then requests filesystem blocks from its image adapter as needed.
"""

from __future__ import annotations

import logging
import sqlite3
import tempfile
from datetime import datetime, timezone
from collections.abc import Generator, Iterable
from pathlib import Path
from typing import Any, Protocol

import pyewf
import pytsk3

from src.models.disk_forensics import DiskForensicResult

logger = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024
MAX_WALK_DEPTH = 64
# Chrome timestamps count from 1601-01-01, not the Unix epoch.
WEBKIT_EPOCH_OFFSET_SECONDS = 11_644_473_600
_BROWSER_DATABASES = {"history", "places.sqlite"}
_RECENT_PATH_MARKERS = ("/recent/", ".lnk")
_USB_HIVE_NAMES = {"system"}


def _to_utc(value: Any, *, chrome: bool) -> str | None:
    """Normalise a browser visit timestamp to an ISO-8601 UTC string.

    Chrome stores microseconds since 1601-01-01; Firefox stores microseconds
    since the Unix epoch.  The raw value is kept alongside this one so the
    original evidence is never lost, but only this field is comparable across
    browsers -- which is what a timeline needs.
    """
    if not isinstance(value, (int, float)) or value <= 0:
        return None
    seconds = value / 1_000_000 - (WEBKIT_EPOCH_OFFSET_SECONDS if chrome else 0)
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


class ImageReader(Protocol):
    """Small streaming interface shared by raw and E01 images."""

    def iter_chunks(self, chunk_size: int = CHUNK_SIZE) -> Generator[bytes, None, None]: ...

    def close(self) -> None: ...


class RawImage:
    """Raw/DD reader. Each yielded value is at most ``chunk_size`` bytes."""

    def __init__(self, image_path: str | Path) -> None:
        self.path = Path(image_path)
        self._file = self.path.open("rb")

    def iter_chunks(self, chunk_size: int = CHUNK_SIZE) -> Generator[bytes, None, None]:
        while chunk := self._file.read(chunk_size):
            yield chunk

    def read_at(self, offset: int, size: int) -> bytes:
        self._file.seek(offset)
        return self._file.read(size)

    def get_size(self) -> int:
        return self.path.stat().st_size

    def close(self) -> None:
        self._file.close()


class EwfImage:
    """E01 reader backed by libewf's offset reads."""

    def __init__(self, image_path: str | Path) -> None:
        self.path = Path(image_path)
        self._handle = pyewf.handle()
        self._handle.open(pyewf.glob(str(self.path)))

    def iter_chunks(self, chunk_size: int = CHUNK_SIZE) -> Generator[bytes, None, None]:
        offset = 0
        size = self._handle.get_media_size()
        while offset < size:
            block = self._handle.read_buffer_at_offset(min(chunk_size, size - offset), offset)
            if not block:
                return
            offset += len(block)
            yield block

    def close(self) -> None:
        self._handle.close()


class _EwfTskImage(pytsk3.Img_Info):
    """Expose an E01 handle to pytsk3 without materialising it on disk."""

    def __init__(self, ewf: EwfImage) -> None:
        self._ewf = ewf
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset: int, size: int) -> bytes:
        return self._ewf._handle.read_buffer_at_offset(size, offset)

    def get_size(self) -> int:
        return self._ewf._handle.get_media_size()


class _RawTskImage(pytsk3.Img_Info):
    """Make pytsk3 request raw-image blocks from RawImage on demand."""

    def __init__(self, raw: RawImage) -> None:
        self._raw = raw
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset: int, size: int) -> bytes:
        return self._raw.read_at(offset, size)

    def get_size(self) -> int:
        return self._raw.get_size()


class DiskForensicsClient:
    """Open `.raw`, `.dd`, and `.E01` images and extract disk evidence."""

    def __init__(self, chunk_size: int = CHUNK_SIZE) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self.chunk_size = chunk_size

    def open_image(self, image_path: str | Path) -> ImageReader:
        path = Path(image_path)
        # Check existence up front: libewf's glob on a missing .E01 raises an
        # opaque MemoryError ("unable to free globbed filenames") rather than a
        # clear not-found error, which is baffling when the path is simply wrong.
        if not path.is_file():
            raise FileNotFoundError(f"disk image not found: {path}")
        if path.suffix.lower() == ".e01":
            return EwfImage(path)
        if path.suffix.lower() not in {".raw", ".dd", ".img"}:
            raise ValueError("unsupported disk image; expected .E01, .raw, .dd, or .img")
        return RawImage(path)

    def analyze(self, image_path: str | Path) -> DiskForensicResult:
        """Populate every DiskForensicResult evidence category from one image.

        Entries are categorised one at a time rather than collected into a
        list first.  A walked entry holds a live pytsk3 file object, so
        retaining every entry costs roughly 3KB per file on the image -- over
        a gigabyte on a 20GB Windows image with a normal file count.  Here
        peak memory tracks the number of *findings*, not the number of files.
        """
        reader = self.open_image(image_path)
        try:
            fs = self._open_filesystem(image_path, reader)
            result = DiskForensicResult(image_path=str(image_path))
            for entry in self._walk_files(fs):
                batch = (entry,)
                result.deleted_files.extend(self.extract_deleted_files(batch))
                result.recently_accessed_files.extend(self.extract_recently_accessed_files(batch))
                result.browser_history.extend(self.extract_browser_history(batch))
                result.usb_artifacts.extend(self.extract_usb_artifacts(batch))
            return result
        finally:
            reader.close()

    def _open_filesystem(self, image_path: str | Path, reader: ImageReader) -> Any:
        image = _EwfTskImage(reader) if isinstance(reader, EwfImage) else _RawTskImage(reader)
        try:
            return pytsk3.FS_Info(image)
        except OSError:
            # Challenge images commonly contain an MBR/GPT rather than a
            # filesystem at byte zero. Use the first allocated partition TSK
            # can open as a filesystem.
            volume = pytsk3.Volume_Info(image)
            for partition in volume:
                if not partition.len or not (partition.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC):
                    continue
                try:
                    return pytsk3.FS_Info(image, offset=partition.start * volume.info.block_size)
                except OSError:
                    continue
            raise RuntimeError(f"no supported filesystem found in disk image: {image_path}")

    def _walk_files(
        self,
        fs: Any,
        directory: str = "/",
        depth: int = 0,
        visited: set[int] | None = None,
    ) -> Generator[dict[str, Any], None, None]:
        """Walk every file, guarding against the loops damaged images contain.

        Forensic images are routinely corrupt or deliberately hostile, so a
        directory tree can cycle back on itself.  Recursion is bounded by
        MAX_WALK_DEPTH and by the set of inode addresses already descended
        into, so a cycle cannot exhaust the stack.
        """
        if depth > MAX_WALK_DEPTH:
            return
        visited = set() if visited is None else visited
        for entry in fs.open_dir(path=directory):
            name = self._text(getattr(entry.info.name, "name", b""))
            if name in {".", ".."}:
                continue
            meta = getattr(entry.info, "meta", None)
            if meta is None:
                continue
            path = f"{directory.rstrip('/')}/{name}"
            is_directory = meta.type == pytsk3.TSK_FS_META_TYPE_DIR
            record = {
                "path": path,
                "name": name,
                "size": int(getattr(meta, "size", 0) or 0),
                "atime": int(getattr(meta, "atime", 0) or 0),
                "mtime": int(getattr(meta, "mtime", 0) or 0),
                "deleted": bool(
                    getattr(meta, "flags", 0) & pytsk3.TSK_FS_META_FLAG_UNALLOC
                    or getattr(entry.info.name, "flags", 0) & pytsk3.TSK_FS_NAME_FLAG_UNALLOC
                ),
                "entry": entry,
            }
            if is_directory:
                inode = getattr(meta, "addr", None)
                if inode is not None:
                    if inode in visited:
                        continue
                    visited.add(inode)
                yield from self._walk_files(fs, path, depth + 1, visited)
            else:
                yield record

    def extract_deleted_files(self, entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self._public_entry(entry) for entry in entries if entry["deleted"]]

    def extract_recently_accessed_files(self, entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            self._public_entry(entry)
            for entry in entries
            if any(marker in entry["path"].lower() for marker in _RECENT_PATH_MARKERS)
        ]

    def extract_browser_history(self, entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for entry in entries:
            if entry["name"].lower() not in _BROWSER_DATABASES or entry["deleted"]:
                continue
            records.extend(self._read_browser_database(entry))
        return records

    def extract_usb_artifacts(self, entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for entry in entries:
            if entry["name"].lower() in _USB_HIVE_NAMES and not entry["deleted"]:
                records.extend(self._read_usb_hive(entry))
        return records

    def _read_browser_database(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        with self._materialize_entry(entry) as database_path:
            try:
                connection = sqlite3.connect(f"file:{database_path}?mode=ro", uri=True)
                try:
                    if entry["name"].lower() == "history":
                        rows = connection.execute("SELECT url, title, last_visit_time FROM urls").fetchall()
                    else:
                        rows = connection.execute("SELECT url, title, last_visit_date FROM moz_places").fetchall()
                finally:
                    connection.close()
            except sqlite3.Error:
                return []
        is_chrome = entry["name"].lower() == "history"
        return [
            {
                "source": entry["path"],
                "url": row[0],
                "title": row[1],
                "last_visit": row[2],
                "last_visit_utc": _to_utc(row[2], chrome=is_chrome),
            }
            for row in rows
        ]

    def _read_usb_hive(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        try:
            from regipy.registry import RegistryHive
        except ImportError:
            # regipy stays optional for callers that only want filesystem
            # evidence. Losing USB artefacts must not cost the caller the
            # deleted files and browser history from the same image.
            logger.warning("regipy is not installed; skipping USB registry extraction")
            return []
        with self._materialize_entry(entry) as hive_path:
            try:
                hive = RegistryHive(hive_path)
            except Exception:
                return []
            records: list[dict[str, Any]] = []
            for key_path in ("ControlSet001\\Enum\\USBSTOR", "ControlSet002\\Enum\\USBSTOR"):
                try:
                    key = hive.get_key(key_path)
                    records.extend({"source": entry["path"], "registry_key": f"{key_path}\\{subkey.name}"} for subkey in key.iter_subkeys())
                except Exception:
                    continue
            return records

    def _materialize_entry(self, entry: dict[str, Any]) -> Generator[Path, None, None]:
        """Copy one small evidence file chunk-by-chunk into a temporary path."""
        class _TempFile:
            def __enter__(inner_self) -> Path:
                inner_self.directory = tempfile.TemporaryDirectory(prefix="heimdall-forensics-")
                inner_self.path = Path(inner_self.directory.name) / entry["name"]
                with inner_self.path.open("wb") as output:
                    offset = 0
                    while offset < entry["size"]:
                        data = entry["entry"].read_random(offset, min(self.chunk_size, entry["size"] - offset))
                        if not data:
                            break
                        output.write(data)
                        offset += len(data)
                return inner_self.path

            def __exit__(inner_self, *_: object) -> None:
                inner_self.directory.cleanup()

        return _TempFile()  # type: ignore[return-value]

    @staticmethod
    def _text(value: bytes | str) -> str:
        return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else str(value)

    @staticmethod
    def _public_entry(entry: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in entry.items() if key != "entry"}
