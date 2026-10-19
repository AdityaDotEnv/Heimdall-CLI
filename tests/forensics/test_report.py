"""Tests for forensic report generation.

``test_e2e_alert_to_report_completes_well_inside_five_minutes`` is the
acceptance test: it runs the real pipeline -- disk evidence and memory plugin
rows through timeline reconstruction into a rendered report -- and asserts the
wall-clock budget.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from src.forensics.report import (
    ReportGenerator,
    confidence_score,
    extract_iocs,
    recommend,
)
from src.forensics.timeline import build_timeline
from src.models import AttackPhase, DiskForensicResult, ForensicReport, InvestigationStatus, TimelineEvent
from src.models.alert import Alert, Severity

UTC = timezone.utc
LAB_DAY = datetime(2024, 3, 14, 9, 0, tzinfo=UTC)
FIVE_MINUTES = 300.0


def at(minutes: int) -> datetime:
    return LAB_DAY + timedelta(minutes=minutes)


def event(minutes: int, description: str, tool: str, phase: AttackPhase, **metadata) -> TimelineEvent:
    return TimelineEvent(
        timestamp=at(minutes), description=description, source_tool=tool, phase=phase, metadata=metadata
    )


@pytest.fixture
def alert() -> Alert:
    return Alert(
        id="alert-001",
        ts=LAB_DAY,
        severity=Severity.CRITICAL,
        rule_id="5710",
        rule_description="SSH brute force: multiple failed logins",
        agent_name="web-01",
        mitre_tactics=["TA0001"],
    )


@pytest.fixture
def timeline() -> list[TimelineEvent]:
    return [
        event(0, "SSH brute force: multiple failed logins", "wazuh", AttackPhase.INITIAL_ACCESS, source_ip="203.0.113.9"),
        event(5, "Browser visit: http://evil.test/payload.exe", "autopsy-cli", AttackPhase.INITIAL_ACCESS,
              url="http://evil.test/payload.exe"),
        event(20, "Process evil.exe (PID 1337) started", "volatility3", AttackPhase.EXECUTION, process="evil.exe", pid=1337),
        event(30, "Scheduled task created", "wazuh", AttackPhase.PERSISTENCE),
        event(40, "TCPv4 connection 10.0.0.5:51000 -> 198.51.100.7:443 (ESTABLISHED)", "volatility3",
              AttackPhase.EXFILTRATION, foreign_addr="198.51.100.7", process="evil.exe"),
    ]


class StubLLM:
    """Stands in for LLMClient; records the prompt so it can be asserted on."""

    def __init__(self, text: str = '{"exec_summary": "First para.\\n\\nSecond para."}', fail: bool = False):
        self.text, self.fail, self.prompts = text, fail, []

    def generate(self, prompt, model, **kwargs):
        self.prompts.append(prompt)
        if self.fail:
            raise RuntimeError("ollama unreachable")
        return type("R", (), {"text": self.text})()


# --------------------------------------------------------------------------- #
# generate()                                                                    #
# --------------------------------------------------------------------------- #


def test_generate_returns_a_populated_forensic_report(alert, timeline):
    report = ReportGenerator().generate(alert, timeline, llm_summary="Given summary.")

    assert isinstance(report, ForensicReport)
    assert report.alert_id == "alert-001"
    assert report.status is InvestigationStatus.COMPLETE
    assert report.exec_summary == "Given summary."
    assert report.timeline == timeline
    assert report.recommendations and report.iocs
    assert 0.0 <= report.confidence_score <= 1.0


def test_generate_sorts_an_out_of_order_timeline(alert, timeline):
    report = ReportGenerator().generate(alert, list(reversed(timeline)), llm_summary="x")
    stamps = [e.timestamp for e in report.timeline]

    assert stamps == sorted(stamps)


def test_generate_requests_a_summary_when_none_is_supplied(alert, timeline):
    llm = StubLLM()
    report = ReportGenerator(llm_client=llm).generate(alert, timeline)

    assert report.exec_summary == "First para.\n\nSecond para."
    assert report.investigator == "llm-agent"
    # The prompt must carry the evidence the model is told not to go beyond.
    assert "evil.exe" in llm.prompts[0] and "alert-001" in llm.prompts[0]


def test_a_failing_llm_does_not_cost_the_analyst_the_evidence(alert, timeline):
    """Losing the prose must not lose the timeline, IOCs or recommendations."""
    report = ReportGenerator(llm_client=StubLLM(fail=True)).generate(alert, timeline)

    assert report.exec_summary is None
    assert len(report.timeline) == 5
    assert report.iocs and report.recommendations
    assert report.status is InvestigationStatus.COMPLETE


def test_bare_prose_from_the_model_is_accepted(alert, timeline):
    """Local models do not always honour a JSON format request."""
    report = ReportGenerator(llm_client=StubLLM(text="Just prose, no JSON.")).generate(alert, timeline)

    assert report.exec_summary == "Just prose, no JSON."


def test_an_explicit_summary_is_never_overridden_by_the_llm(alert, timeline):
    llm = StubLLM()
    report = ReportGenerator(llm_client=llm).generate(alert, timeline, llm_summary="Analyst wrote this.")

    assert report.exec_summary == "Analyst wrote this."
    assert llm.prompts == []


# --------------------------------------------------------------------------- #
# IOC extraction                                                                #
# --------------------------------------------------------------------------- #


def test_iocs_are_extracted_from_descriptions_and_metadata(timeline):
    iocs = {(i.ioc_type, i.value) for i in extract_iocs(timeline)}

    assert ("url", "http://evil.test/payload.exe") in iocs
    assert ("ip", "198.51.100.7") in iocs
    assert ("ip", "203.0.113.9") in iocs
    assert ("process", "evil.exe") in iocs


def test_private_and_loopback_addresses_are_not_reported_as_indicators():
    """They describe the host under investigation, not something to hunt."""
    events = [event(0, "conn 10.0.0.5 -> 192.168.1.9 via 127.0.0.1 and 172.16.0.2", "volatility3", AttackPhase.UNKNOWN)]
    assert [i for i in extract_iocs(events) if i.ioc_type == "ip"] == []


def test_routable_172_addresses_are_still_reported():
    events = [event(0, "conn to 172.32.0.9", "volatility3", AttackPhase.UNKNOWN)]
    assert [i.value for i in extract_iocs(events) if i.ioc_type == "ip"] == ["172.32.0.9"]


def test_iocs_are_deduplicated_across_events():
    repeated = [event(m, "beacon to 198.51.100.7", "volatility3", AttackPhase.EXFILTRATION) for m in range(5)]
    assert len([i for i in extract_iocs(repeated) if i.ioc_type == "ip"]) == 1


def test_hashes_are_extracted_only_at_known_digest_lengths():
    events = [event(0, "md5 d41d8cd98f00b204e9800998ecf8427e and stray beefcafe", "autopsy-cli", AttackPhase.UNKNOWN)]
    values = [i.value for i in extract_iocs(events) if i.ioc_type == "hash"]

    assert values == ["d41d8cd98f00b204e9800998ecf8427e"]


# --------------------------------------------------------------------------- #
# Recommendations and confidence                                                #
# --------------------------------------------------------------------------- #


def test_recommendations_only_cover_phases_actually_observed():
    persistence_only = [event(0, "Scheduled task created", "wazuh", AttackPhase.PERSISTENCE)]
    text = " ".join(recommend(persistence_only, []))

    assert "scheduled tasks" in text.lower()
    assert "disclosure assessment" not in text.lower()  # no exfiltration was seen


def test_an_unattributable_timeline_says_so_rather_than_advising_blindly():
    unknown = [event(0, "Deleted file: /tmp/x", "autopsy-cli", AttackPhase.UNKNOWN)]
    assert "review the raw evidence manually" in recommend(unknown, [])[0]


def test_confidence_rewards_corroboration_not_volume():
    one_source = [event(m, f"Process p{m} started", "volatility3", AttackPhase.EXECUTION) for m in range(20)]
    three_sources = [
        event(0, "brute force", "wazuh", AttackPhase.INITIAL_ACCESS),
        event(1, "process started", "volatility3", AttackPhase.EXECUTION),
        event(2, "task created", "wazuh", AttackPhase.PERSISTENCE),
        event(3, "file accessed", "autopsy-cli", AttackPhase.EXFILTRATION),
    ]
    assert confidence_score(three_sources, "summary") > confidence_score(one_source, "summary")


def test_confidence_is_zero_without_evidence_and_bounded_with_it(timeline):
    assert confidence_score([], None) == 0.0
    assert confidence_score([event(0, "x", "t", AttackPhase.UNKNOWN)], None) == pytest.approx(0.1)
    assert 0.0 < confidence_score(timeline, "summary") <= 1.0


# --------------------------------------------------------------------------- #
# Output formats                                                                #
# --------------------------------------------------------------------------- #


def test_json_leads_with_the_fields_the_schema_names(alert, timeline):
    generator = ReportGenerator()
    payload = json.loads(generator.to_json(generator.generate(alert, timeline, llm_summary="s")))

    assert list(payload)[:8] == [
        "report_id", "alert_id", "evidence_tier", "exec_summary", "iocs",
        "timeline", "recommendations", "confidence_score",
    ]
    # Pydantic spells UTC as "...Z" while timeline.to_json uses "...+00:00".
    # Both are valid ISO-8601 UTC, so assert the property that matters rather
    # than one spelling of it.
    parsed = datetime.fromisoformat(payload["timeline"][0]["timestamp"].replace("Z", "+00:00"))
    assert parsed.utcoffset() == timedelta(0)
    assert parsed == LAB_DAY


def test_html_is_self_contained_printable_and_embeds_the_timeline(alert, timeline):
    generator = ReportGenerator()
    page = generator.to_html(generator.generate(alert, timeline, llm_summary="Para one.\n\nPara two."))

    assert page.lstrip().startswith("<!DOCTYPE html>")
    assert "@media print" in page
    assert "src=" not in page and "<script" not in page  # nothing external, nothing executable
    for expected in ("evil.exe", "Scheduled task created", "initial_access", "exfiltration"):
        assert expected in page
    assert page.count("<p>Para one.</p>") == 1 and "<p>Para two.</p>" in page


def test_html_escapes_evidence_and_llm_output(alert):
    """Descriptions come from disk images and the summary comes from a model;
    neither is trusted input."""
    hostile = [event(0, "<img src=x onerror=alert(1)>", "autopsy-cli", AttackPhase.UNKNOWN)]
    generator = ReportGenerator()
    page = generator.to_html(generator.generate(alert, hostile, llm_summary="<script>alert('llm')</script>"))

    assert "<img src=x" not in page
    assert "<script>alert('llm')" not in page
    assert "&lt;img src=x" in page and "&lt;script&gt;" in page


def test_empty_investigation_still_renders_both_formats(alert):
    generator = ReportGenerator()
    report = generator.generate(alert, [], llm_summary=None)

    assert report.confidence_score == 0.0
    assert json.loads(generator.to_json(report))["timeline"] == []
    page = generator.to_html(report)
    assert "No timeline events were reconstructed." in page
    assert "No executive summary was generated" in page


# --------------------------------------------------------------------------- #
# The end-to-end budget AC5 asks for                                            #
# --------------------------------------------------------------------------- #


def test_e2e_alert_to_report_completes_well_inside_five_minutes(alert):
    """Alert -> timeline reconstruction -> report -> both formats, timed.

    The LLM is stubbed because the budget is about the pipeline, not about a
    model's latency on someone's laptop; a real Ollama call is measured
    separately in the llm_eval suite.
    """
    volatility = {
        "pslist": [
            {"PID": 1337, "ImageFileName": "evil.exe", "CreateTime": at(20).isoformat(), "PPID": 1000},
            {"PID": 1000, "ImageFileName": "svchost.exe", "CreateTime": at(15).isoformat(), "PPID": 4},
        ],
        "netscan": [
            {"Created": at(40).isoformat(), "ForeignAddr": "198.51.100.7", "ForeignPort": 443,
             "LocalAddr": "10.0.0.5", "LocalPort": 51000, "State": "ESTABLISHED", "Proto": "TCPv4",
             "Owner": "evil.exe", "PID": 1337},
        ],
        "malfind": [{"PID": 1337, "Process": "evil.exe", "Start VPN": "0x7ff6", "Protection": "PAGE_EXECUTE_READWRITE"}],
    }
    disk = DiskForensicResult(
        image_path="/evidence/lab.E01",
        browser_history=[{"url": "http://evil.test/payload.exe", "last_visit_utc": at(5).isoformat()}],
        recently_accessed_files=[{"path": "/Users/j/Recent/payload.lnk", "atime": int(at(25).timestamp())}],
        deleted_files=[{"path": "/tmp/stage.bin", "mtime": int(at(44).timestamp())}],
    )

    started = time.perf_counter()
    timeline = build_timeline(volatility=volatility, disk=disk, alerts=[alert])
    generator = ReportGenerator(llm_client=StubLLM())
    report = generator.generate(
        alert, timeline, memory_image_path="/evidence/mem.raw", disk_image_path="/evidence/lab.E01",
        volatility_plugins_run=["pslist", "netscan", "malfind"],
    )
    report_json, report_html = generator.to_json(report), generator.to_html(report)
    elapsed = time.perf_counter() - started

    assert elapsed < FIVE_MINUTES, f"pipeline took {elapsed:.1f}s, budget is {FIVE_MINUTES:.0f}s"

    # The budget is meaningless unless the report is actually complete.
    assert report.exec_summary and report.confidence_score > 0
    assert len(report.timeline) == 8
    assert {i.ioc_type for i in report.iocs} >= {"ip", "url", "process"}
    assert json.loads(report_json)["confidence_score"] == report.confidence_score
    assert report_html.count("<tr>") >= len(report.timeline)


def test_processes_are_not_indicators_merely_for_running():
    """pslist returns every process on the host; treating each as an IOC
    would bury the handful that matter."""
    events = [
        event(0, "Process svchost.exe (PID 1000) started", "volatility3", AttackPhase.EXECUTION,
              process="svchost.exe", plugin="pslist"),
        event(1, "Injected executable memory in evil.exe (PID 1337)", "volatility3", AttackPhase.EXECUTION,
              process="evil.exe", plugin="malfind"),
    ]
    processes = [i.value for i in extract_iocs(events) if i.ioc_type == "process"]

    assert processes == ["evil.exe"]


def test_confidence_never_reads_as_certainty():
    """A rule-based score has no basis for claiming an analyst can be sure."""
    strongest = [
        event(0, "brute force", "wazuh", AttackPhase.INITIAL_ACCESS),
        event(1, "process started", "volatility3", AttackPhase.EXECUTION),
        event(2, "task created", "wazuh", AttackPhase.PERSISTENCE),
        event(3, "upload", "autopsy-cli", AttackPhase.EXFILTRATION),
    ]
    assert confidence_score(strongest, "summary") <= 0.85
