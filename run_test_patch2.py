import re

with open("tests/orchestration/test_graph.py", "r") as f:
    content = f.read()

stub_guard = """
class StubHallucinationGuard:
    def __init__(self, result=None):
        self.result = result
        self.calls = 0

    def check(self, alert, triage_result, ml_classification, triage_prompt, triage_response, input_text=None, **kwargs):
        self.calls += 1
        return self.result
"""
if "StubHallucinationGuard" not in content:
    content = content.replace("class StubExplainer:", stub_guard + "\nclass StubExplainer:")

tests_str = """
def test_reason_node_skips_guard_when_no_ml_classification(alert):
    guard = StubHallucinationGuard()
    runner, _ = make_runner(detector=None, triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 0

def test_reason_node_calls_guard_on_conflict(alert):
    from src.models.conflict import ConflictRecord, ConflictStatus
    from datetime import datetime, timezone
    record = ConflictRecord(
        id="test-conflict",
        alert_id="test",
        status=ConflictStatus.CONFLICT,
        llm_verdict="escalate",
        llm_confidence=0.9,
        llm_says_malicious=True,
        ml_model_family="cnn",
        ml_predicted_class="benign",
        ml_says_malicious=False,
        detected_at=datetime.now(timezone.utc),
        triage_prompt="p",
        triage_response="r"
    )
    guard = StubHallucinationGuard(result=record)
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 1
    assert "conflict" in state
    assert state["conflict"]["status"] == "conflict"

def test_reason_node_calls_guard_on_agreement(alert):
    from src.models.conflict import ConflictRecord, ConflictStatus
    from datetime import datetime, timezone
    record = ConflictRecord(
        id="test-agreement",
        alert_id="test",
        status=ConflictStatus.AGREEMENT,
        llm_verdict="escalate",
        llm_confidence=0.9,
        llm_says_malicious=True,
        ml_model_family="cnn",
        ml_predicted_class="malicious",
        ml_says_malicious=True,
        detected_at=datetime.now(timezone.utc),
        triage_prompt="p",
        triage_response="r"
    )
    guard = StubHallucinationGuard(result=record)
    runner, _ = make_runner(detector=StubDetector(), triager=StubTriager(), hallucination_guard=guard, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    assert guard.calls == 1
    assert "conflict" in state
    assert state["conflict"]["status"] == "agreement"
"""
if "test_reason_node_skips_guard_when_no_ml_classification" not in content:
    content += "\n" + tests_str

with open("tests/orchestration/test_graph.py", "w") as f:
    f.write(content)

