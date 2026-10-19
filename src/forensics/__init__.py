"""Forensics layer: Volatility3 memory analysis and libewf/pytsk3 disk forensics.

Disk forensics (``DiskForensicsClient``) is loaded lazily because it depends on
``pyewf`` — a C extension that requires the ``libewf-dev`` system package and
cannot be installed on Windows via pip.  Loading it eagerly would cause every
test touching this package to fail at collection, even tests that only need
pure-Python submodules such as ``report`` or ``timeline``.

Every other public name is imported eagerly; they carry no heavy native deps.
"""

from .client import ForensicsClient, detect_fileless_indicators, parse_malfind
from .evidence import (
    ConfidenceClass,
    EvidenceTier,
    FindingProvenance,
    ForensicStatus,
    ForensicStatusCode,
    classify_error,
)
from .report import ReportGenerator, extract_iocs, recommend
from .timeline import Epoch, build_timeline, normalize_timestamp, to_html, to_json

__all__ = [
    "ConfidenceClass",
    "DiskForensicsClient",
    "Epoch",
    "EvidenceTier",
    "FindingProvenance",
    "ForensicStatus",
    "ForensicStatusCode",
    "ForensicsClient",
    "ReportGenerator",
    "build_timeline",
    "classify_error",
    "extract_iocs",
    "detect_fileless_indicators",
    "normalize_timestamp",
    "parse_malfind",
    "recommend",
    "to_html",
    "to_json",
]


def __getattr__(name: str):  # PEP 562 — deferred submodule attribute
    if name == "DiskForensicsClient":
        # Imported on first access rather than at package load time.
        # pyewf requires the libewf-dev system package, which is unavailable
        # on Windows and absent from minimal Linux images.  Callers that never
        # use disk forensics pay no import cost; callers that do get a clear
        # ImportError with pip/apt guidance if the library is missing.
        from .disk import DiskForensicsClient  # noqa: PLC0415
        return DiskForensicsClient
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
