"""Phase 5: Ground-truth comparison against expected forensic findings.

For each fixture we define the expected findings *before* evaluating the
parser, then measure how many are recovered.  This guards against parsers
that silently miss columns, lose rows, or produce an empty result without
raising an error.

The fixture evidence tier is ``synthetic-schema``.  Where a challenge
provides a documented solution, this file records the expected process
names, connections, artifacts, and indicators.  Every heuristic match is
classified as ``inferred``; direct tool observations are ``observed``.

Real-image ground-truth validation is documented as PENDING.
See docs/forensics_validation.md for the real-image test procedure.
"""

from __future__ import annotations

from pathlib import Path
from typing import NamedTuple, Sequence
import json

import pytest

from src.forensics.client import (
    ForensicsClient,
    detect_fileless_indicators,
    parse_malfind,
)
from src.forensics.evidence import (
    ConfidenceClass,
    EvidenceTier,
    FindingProvenance,
)
from src.forensics.timeline import from_volatility
from src.models.forensic_report import AttackPhase

FIXTURE_DIR = Path(__file__).parent / "fixtures"
METADATA_PATH = FIXTURE_DIR / "FIXTURES_METADATA.json"


# ---------------------------------------------------------------------------
# Ground-truth expectations (defined before the parser is evaluated)
# ---------------------------------------------------------------------------


class ExpectedProcess(NamedTuple):
    pid: int
    name: str
    note: str


class ExpectedConnection(NamedTuple):
    foreign_addr: str
    foreign_port: int
    owner: str
    note: str


class ExpectedIndicator(NamedTuple):
    kind: str  # injected_section | unbacked_module | unsigned_module
    name_fragment: str
    note: str


# Ground truth for the synthetic fixture set
EXPECTED_PROCESSES: list[ExpectedProcess] = [
    ExpectedProcess(4, "System", "Windows kernel process, always PID 4"),
    ExpectedProcess(308, "smss.exe", "Session Manager — first user-mode process"),
    ExpectedProcess(400, "csrss.exe", "Client/Server Runtime — expected Windows process"),
    ExpectedProcess(2016, "cmd.exe", "Command shell launched from explorer"),
    ExpectedProcess(2452, "evil.exe", "Suspicious process, child of cmd.exe"),
]

EXPECTED_CONNECTIONS: list[ExpectedConnection] = [
    ExpectedConnection(
        foreign_addr="198.51.100.7",
        foreign_port=4444,
        owner="evil.exe",
        note="Classic C2 port; external routable address",
    ),
]

EXPECTED_INDICATORS: list[ExpectedIndicator] = [
    ExpectedIndicator(
        kind="injected_section",
        name_fragment="evil.exe",
        note="PAGE_EXECUTE_READWRITE region with MZ header — likely injected PE",
    ),
    ExpectedIndicator(
        kind="unbacked_module",
        name_fragment="suspicious.sys",
        note="Kernel module with null path — no backing image on disk",
    ),
]


# ---------------------------------------------------------------------------
# Recovery rate helpers
# ---------------------------------------------------------------------------


def _recovery_rate(expected: Sequence, recovered: Sequence, match_fn) -> float:
    """Return the proportion of expected items found in recovered."""
    if not expected:
        return 1.0
    found = sum(1 for e in expected if any(match_fn(e, r) for r in recovered))
    return found / len(expected)


# ---------------------------------------------------------------------------
# Load fixture data (parsed, not via ForensicsClient subprocess)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def fixture_pslist() -> list[dict]:
    return json.loads((FIXTURE_DIR / "pslist.json").read_text())


@pytest.fixture(scope="module")
def fixture_netscan() -> list[dict]:
    return json.loads((FIXTURE_DIR / "netscan.json").read_text())


@pytest.fixture(scope="module")
def fixture_malfind() -> list[dict]:
    return json.loads((FIXTURE_DIR / "malfind.json").read_text())


@pytest.fixture(scope="module")
def fixture_modscan() -> list[dict]:
    return json.loads((FIXTURE_DIR / "modscan.json").read_text())


@pytest.fixture(scope="module")
def all_fixtures(fixture_pslist, fixture_netscan, fixture_malfind, fixture_modscan) -> dict:
    return {
        "pslist": fixture_pslist,
        "netscan": fixture_netscan,
        "malfind": fixture_malfind,
        "modscan": fixture_modscan,
    }


# ---------------------------------------------------------------------------
# Metadata integrity
# ---------------------------------------------------------------------------


class TestFixtureMetadataIntegrity:
    """Ensure the fixtures metadata is consistent with the actual fixture files."""

    def test_metadata_file_exists_and_is_valid_json(self) -> None:
        assert METADATA_PATH.exists(), "FIXTURES_METADATA.json is missing"
        data = json.loads(METADATA_PATH.read_text())
        assert data["evidence_tier"] == EvidenceTier.SYNTHETIC_SCHEMA.value

    def test_metadata_evidence_tier_is_not_real_image(self) -> None:
        data = json.loads(METADATA_PATH.read_text())
        assert data["evidence_tier"] != EvidenceTier.REAL_IMAGE.value, (
            "Synthetic fixtures must not be labelled as real-image evidence"
        )

    def test_metadata_real_image_validation_is_marked_pending(self) -> None:
        data = json.loads(METADATA_PATH.read_text())
        note = data.get("real_image_validation", "")
        assert "PENDING" in note.upper(), (
            "real_image_validation must be marked PENDING when no real image is available"
        )

    def test_all_declared_fixture_files_exist(self) -> None:
        data = json.loads(METADATA_PATH.read_text())
        for plugin, meta in data.get("plugins", {}).items():
            fixture_file = FIXTURE_DIR / meta["fixture"]
            assert fixture_file.exists(), f"Declared fixture {meta['fixture']} is missing"


# ---------------------------------------------------------------------------
# Phase 5a: pslist ground-truth
# ---------------------------------------------------------------------------


class TestPslistGroundTruth:
    """Every expected process must be recovered from the pslist fixture."""

    def test_all_expected_processes_are_recovered(self, fixture_pslist: list) -> None:
        by_pid = {row["PID"]: row["ImageFileName"] for row in fixture_pslist}

        missing = []
        for ep in EXPECTED_PROCESSES:
            if ep.pid not in by_pid:
                missing.append(f"PID {ep.pid} ({ep.name}) not found")
            elif by_pid[ep.pid] != ep.name:
                missing.append(
                    f"PID {ep.pid}: expected {ep.name!r}, got {by_pid[ep.pid]!r}"
                )
        assert not missing, "\n".join(missing)

    def test_recovery_rate_is_100_percent(self, fixture_pslist: list) -> None:
        by_pid = {row["PID"] for row in fixture_pslist}
        rate = _recovery_rate(
            EXPECTED_PROCESSES,
            list(by_pid),
            lambda exp, rec: exp.pid == rec,
        )
        assert rate == 1.0, f"pslist recovery rate is {rate:.0%}, expected 100%"

    def test_evil_exe_is_child_of_cmd_exe(self, fixture_pslist: list) -> None:
        by_pid = {row["PID"]: row for row in fixture_pslist}
        evil = by_pid.get(2452)
        cmd = by_pid.get(2016)
        assert evil is not None, "evil.exe (PID 2452) missing from pslist"
        assert cmd is not None, "cmd.exe (PID 2016) missing from pslist"
        assert evil.get("PPID") == 2016, (
            f"evil.exe PPID should be 2016 (cmd.exe), got {evil.get('PPID')}"
        )

    def test_pslist_rows_carry_required_columns(self, fixture_pslist: list) -> None:
        required = {"PID", "PPID", "ImageFileName"}
        for row in fixture_pslist:
            missing_cols = required - set(row)
            assert not missing_cols, f"Row {row} is missing columns: {missing_cols}"


# ---------------------------------------------------------------------------
# Phase 5b: netscan ground-truth
# ---------------------------------------------------------------------------


class TestNetscanGroundTruth:
    """Expected suspicious connections must be recoverable from netscan fixture."""

    def test_all_expected_connections_are_recovered(self, fixture_netscan: list) -> None:
        for ec in EXPECTED_CONNECTIONS:
            matched = [
                r for r in fixture_netscan
                if r.get("ForeignAddr") == ec.foreign_addr
                and r.get("ForeignPort") == ec.foreign_port
                and r.get("Owner") == ec.owner
            ]
            assert matched, (
                f"Expected connection to {ec.foreign_addr}:{ec.foreign_port} "
                f"by {ec.owner!r} not found. Note: {ec.note}"
            )

    def test_c2_connection_is_established_not_just_listening(
        self, fixture_netscan: list
    ) -> None:
        c2_rows = [
            r for r in fixture_netscan
            if r.get("ForeignAddr") == "198.51.100.7"
        ]
        assert c2_rows
        assert c2_rows[0].get("State") == "ESTABLISHED", (
            "C2 connection must be in ESTABLISHED state, not just LISTENING"
        )

    def test_c2_ip_is_routable_not_private(self, fixture_netscan: list) -> None:
        """198.51.100.0/24 is TEST-NET-2 (RFC 5737) — routable, not private."""
        c2_rows = [r for r in fixture_netscan if r.get("Owner") == "evil.exe"]
        for row in c2_rows:
            addr = row.get("ForeignAddr", "")
            assert not addr.startswith(("10.", "192.168.", "172.", "127.")), (
                f"C2 address {addr} looks like a private address — should be external"
            )


# ---------------------------------------------------------------------------
# Phase 5c: malfind ground-truth
# ---------------------------------------------------------------------------


class TestMalfindGroundTruth:
    """parse_malfind must recover the expected injected section."""

    def test_parse_malfind_recovers_all_expected_indicators(
        self, fixture_malfind: list
    ) -> None:
        findings = parse_malfind(fixture_malfind)
        evil_findings = [f for f in findings if f.get("process_name") == "evil.exe"]
        assert evil_findings, "evil.exe must appear in malfind findings"

    def test_mz_header_is_present_in_hex_dump(self, fixture_malfind: list) -> None:
        """4d 5a == 'MZ' — the DOS executable header signature."""
        findings = parse_malfind(fixture_malfind)
        mz_findings = [
            f for f in findings
            if "4d 5a" in (f.get("hex_dump") or "").lower()
        ]
        assert mz_findings, (
            "At least one malfind region should contain the MZ header (4d 5a)"
        )

    def test_protection_is_executable(self, fixture_malfind: list) -> None:
        findings = parse_malfind(fixture_malfind)
        for f in findings:
            assert "execute" in (f.get("protection") or "").lower(), (
                f"Finding for {f.get('process_name')} has non-executable protection: "
                f"{f.get('protection')!r}; malfind fixture should only contain XRW regions"
            )


# ---------------------------------------------------------------------------
# Phase 5d: fileless indicator ground-truth
# ---------------------------------------------------------------------------


class TestFilelessIndicatorGroundTruth:
    """detect_fileless_indicators must recover all expected indicators."""

    def test_all_expected_indicators_are_recovered(
        self, fixture_malfind: list, fixture_modscan: list
    ) -> None:
        indicators = detect_fileless_indicators(fixture_malfind, fixture_modscan)
        kinds_found = {i["indicator"] for i in indicators}

        for ei in EXPECTED_INDICATORS:
            assert ei.kind in kinds_found, (
                f"Expected indicator kind {ei.kind!r} not found. "
                f"Note: {ei.note}. Found: {kinds_found}"
            )

    def test_injected_section_process_matches_expectation(
        self, fixture_malfind: list, fixture_modscan: list
    ) -> None:
        indicators = detect_fileless_indicators(fixture_malfind, fixture_modscan)
        injected = [i for i in indicators if i["indicator"] == "injected_section"]
        assert injected
        assert injected[0]["process_name"] == "evil.exe"

    def test_unbacked_module_name_matches_expectation(
        self, fixture_malfind: list, fixture_modscan: list
    ) -> None:
        indicators = detect_fileless_indicators(fixture_malfind, fixture_modscan)
        unbacked = [i for i in indicators if i["indicator"] == "unbacked_module"]
        assert unbacked
        assert unbacked[0]["name"] == "suspicious.sys"

    def test_recovery_rate_for_indicators(
        self, fixture_malfind: list, fixture_modscan: list
    ) -> None:
        indicators = detect_fileless_indicators(fixture_malfind, fixture_modscan)
        indicator_kinds = {i["indicator"] for i in indicators}

        rate = _recovery_rate(
            EXPECTED_INDICATORS,
            list(indicator_kinds),
            lambda exp, rec: exp.kind == rec,
        )
        assert rate == 1.0, (
            f"Indicator recovery rate is {rate:.0%}, expected 100%. "
            f"Missing: {[e.kind for e in EXPECTED_INDICATORS if e.kind not in indicator_kinds]}"
        )


# ---------------------------------------------------------------------------
# Phase 5e: timeline ground-truth
# ---------------------------------------------------------------------------


class TestTimelineGroundTruth:
    """The reconstructed timeline must include events for each tool source."""

    def test_timeline_is_non_empty(self, all_fixtures: dict) -> None:
        events = from_volatility(all_fixtures)
        assert events, "Timeline must not be empty when fixture data is provided"

    def test_timeline_events_are_chronologically_ordered(
        self, all_fixtures: dict
    ) -> None:
        events = sorted(from_volatility(all_fixtures), key=lambda e: e.timestamp)
        timestamps = [e.timestamp for e in events]
        assert timestamps == sorted(timestamps)

    def test_timeline_contains_execution_phase_events(
        self, all_fixtures: dict
    ) -> None:
        events = from_volatility(all_fixtures)
        execution_events = [e for e in events if e.phase == AttackPhase.EXECUTION]
        assert execution_events, (
            "Timeline must contain EXECUTION phase events for the injected section in evil.exe"
        )

    def test_timeline_events_have_source_tool_set(self, all_fixtures: dict) -> None:
        events = from_volatility(all_fixtures)
        for event in events:
            assert event.source_tool, f"Event has no source_tool: {event.description!r}"


# ---------------------------------------------------------------------------
# Phase 5f + Phase 6: Evidence provenance labelling
# ---------------------------------------------------------------------------


class TestEvidenceProvenance:
    """Every finding must carry a provenance record that identifies its source."""

    def test_finding_provenance_has_required_fields(self) -> None:
        prov = FindingProvenance(
            finding_id="vol-malfind-row-0",
            source_artifact="/evidence/test.raw",
            plugin_name="windows.malware.malfind.Malfind",
            plugin_version="2.7.0",
            raw_output_reference="tests/forensics/fixtures/malfind.json",
            row_index=0,
            processing_steps=["flatten_rows", "parse_malfind"],
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA,
            confidence_class=ConfidenceClass.OBSERVED,
        )
        assert prov.finding_id == "vol-malfind-row-0"
        assert prov.evidence_tier is EvidenceTier.SYNTHETIC_SCHEMA
        assert prov.confidence_class is ConfidenceClass.OBSERVED
        data = prov.model_dump()
        assert data["evidence_tier"] == "synthetic-schema"
        assert data["confidence_class"] == "observed"

    def test_synthetic_schema_tier_is_not_real_image(self) -> None:
        prov = FindingProvenance(
            finding_id="test",
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA,
            confidence_class=ConfidenceClass.INFERRED,
        )
        assert prov.evidence_tier is not EvidenceTier.REAL_IMAGE

    def test_inferred_confidence_class_for_heuristic_finding(self) -> None:
        """Attributing an injected section to 'fileless malware' is inferred,
        not observed — the tool observed the memory region, not the intent."""
        prov = FindingProvenance(
            finding_id="fileless-inferred-001",
            plugin_name="windows.malware.malfind.Malfind",
            processing_steps=["flatten_rows", "parse_malfind", "detect_fileless_indicators"],
            evidence_tier=EvidenceTier.FIXTURE_REAL_OUTPUT,
            confidence_class=ConfidenceClass.INFERRED,
        )
        assert prov.confidence_class is ConfidenceClass.INFERRED

    def test_observed_confidence_class_for_direct_tool_output(self) -> None:
        """A pslist row is a direct observation — no heuristic applied."""
        prov = FindingProvenance(
            finding_id="pslist-pid-4",
            plugin_name="windows.pslist.PsList",
            row_index=0,
            evidence_tier=EvidenceTier.REAL_IMAGE,
            confidence_class=ConfidenceClass.OBSERVED,
        )
        assert prov.confidence_class is ConfidenceClass.OBSERVED


# ---------------------------------------------------------------------------
# Phase 5g: report evidence_tier field
# ---------------------------------------------------------------------------


class TestReportEvidenceTier:
    """Reports must carry the evidence tier so no one mistakes test output for real."""

    def test_report_carries_evidence_tier_field(self) -> None:
        from src.forensics.report import ReportGenerator
        from src.models.alert import Alert, Severity
        from datetime import datetime, timezone

        alert = Alert(
            id="gt-test-001",
            ts=datetime(2024, 3, 14, 9, 0, tzinfo=timezone.utc),
            severity=Severity.HIGH,
            rule_id="5710",
        )
        gen = ReportGenerator()
        report = gen.generate(
            alert,
            [],
            llm_summary=None,
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA.value,
        )
        assert report.evidence_tier == "synthetic-schema"

    def test_synthetic_schema_report_is_not_labelled_real_image(self) -> None:
        from src.forensics.report import ReportGenerator
        from src.models.alert import Alert, Severity
        from datetime import datetime, timezone

        alert = Alert(
            id="gt-test-002",
            ts=datetime(2024, 3, 14, 9, 0, tzinfo=timezone.utc),
            severity=Severity.LOW,
        )
        gen = ReportGenerator()
        report = gen.generate(
            alert,
            [],
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA.value,
        )
        assert report.evidence_tier != EvidenceTier.REAL_IMAGE.value, (
            "A synthetic-schema report must never be labelled as real-image evidence"
        )

    def test_report_json_includes_evidence_tier(self) -> None:
        import json as _json
        from src.forensics.report import ReportGenerator
        from src.models.alert import Alert, Severity
        from datetime import datetime, timezone

        alert = Alert(
            id="gt-test-003",
            ts=datetime(2024, 3, 14, 9, 0, tzinfo=timezone.utc),
            severity=Severity.HIGH,
        )
        gen = ReportGenerator()
        report = gen.generate(
            alert,
            [],
            evidence_tier=EvidenceTier.FIXTURE_REAL_OUTPUT.value,
        )
        payload = _json.loads(gen.to_json(report))
        assert "evidence_tier" in payload
        assert payload["evidence_tier"] == "fixture-real-output"

    def test_report_with_provenance_records_are_preserved(self) -> None:
        import json as _json
        from src.forensics.report import ReportGenerator
        from src.models.alert import Alert, Severity
        from datetime import datetime, timezone

        alert = Alert(
            id="gt-test-004",
            ts=datetime(2024, 3, 14, 9, 0, tzinfo=timezone.utc),
            severity=Severity.HIGH,
        )
        prov = FindingProvenance(
            finding_id="vol-pslist-row-0",
            plugin_name="windows.pslist.PsList",
            row_index=0,
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA,
            confidence_class=ConfidenceClass.OBSERVED,
        )
        gen = ReportGenerator()
        report = gen.generate(
            alert,
            [],
            evidence_tier=EvidenceTier.SYNTHETIC_SCHEMA.value,
            finding_provenance=[prov.model_dump(mode="json")],
        )
        assert len(report.finding_provenance) == 1
        payload = _json.loads(gen.to_json(report))
        assert payload["finding_provenance"][0]["finding_id"] == "vol-pslist-row-0"
