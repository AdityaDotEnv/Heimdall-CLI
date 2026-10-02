import re

with open("tests/orchestration/test_graph.py", "r") as f:
    content = f.read()

stub_explainer = """
class StubExplainer:
    def __init__(self, result=None):
        self.result = result or {"explanation": "Mock explanation narrative", "feature_attributions": [{"feature_name": "mock_feature", "attribution": 0.99}]}
        self.calls = 0

    def explain(self, classification):
        self.calls += 1
        return self.result

"""

if "StubExplainer" not in content:
    content = content.replace("class StubDetector:", stub_explainer + "class StubDetector:")

test_integration = """
def test_reason_node_receives_explanation(alert):
    explainer = StubExplainer()
    triager = StubTriager()
    runner, _ = make_runner(detector=StubDetector(), explainer=explainer, triager=triager, disk_client=StubDiskClient())
    state = runner.run(alert, disk_image_path="/evidence/lab.E01")
    
    # Assert explanation was passed to triager
    assert explainer.calls > 0
    # In StubTriager, we don't currently capture 'explanation', we need to capture it!
"""
# we need to also update StubTriager to capture explanation.
content = re.sub(
    r"def triage\(self, alert, context=None\):",
    "def triage(self, alert, context=None, explanation=None):\n        self.last_explanation = explanation",
    content
)

if "test_reason_node_receives_explanation" not in content:
    content += "\n\ndef test_reason_node_receives_explanation(alert):\n    explainer = StubExplainer()\n    triager = StubTriager()\n    runner, _ = make_runner(detector=StubDetector(), explainer=explainer, triager=triager, disk_client=StubDiskClient())\n    state = runner.run(alert, disk_image_path=\"/evidence/lab.E01\")\n    assert explainer.calls > 0\n    assert triager.last_explanation is not None\n    assert triager.last_explanation[\"explanation\"] == \"Mock explanation narrative\"\n"

with open("tests/orchestration/test_graph.py", "w") as f:
    f.write(content)
