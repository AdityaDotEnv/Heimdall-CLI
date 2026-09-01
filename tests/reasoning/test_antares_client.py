import json

import pytest

from src.reasoning.antares_client import AntaresClient, AntaresConfigError, load_tokenizer
from src.reasoning.antares_prompts import ANTARES_TOOLS_SCHEMA
from src.reasoning.sandbox import SandboxExecutor


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import os\nos.system(user_input)\n")
    return repo


class FakeGeneration:
    def __init__(self, text):
        self.text = text


class ScriptedLLM:
    """Fake LLMClient that returns canned responses in order, and records
    what it was called with."""

    def __init__(self, script: list[str]):
        self._script = list(script)
        self.calls: list[dict] = []

    def generate(self, prompt, model, timeout=None, max_retries=None, json_format=True, raw=False):
        self.calls.append({"prompt": prompt, "model": model, "json_format": json_format, "raw": raw})
        text = self._script.pop(0)
        return FakeGeneration(text)


class RecordingTokenizer:
    """Fake tokenizer that just concatenates messages, and records every
    call so tests can inspect what was sent."""

    def __init__(self):
        self.calls: list[dict] = []

    def apply_chat_template(self, messages, tools=None, add_generation_prompt=True, tokenize=False):
        self.calls.append({"messages": [dict(m) for m in messages], "tools": tools})
        return "\n".join(m["content"] for m in messages)


def tool_call(name: str, arguments: dict, think: str = "reasoning") -> str:
    return f'<think>{think}</think><tool_call>{json.dumps({"name": name, "arguments": arguments})}</tool_call>'


def test_investigate_submits_vulnerable_files_after_terminal_call(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = [
        tool_call("terminal", {"command": "grep -rn os.system ."}),
        tool_call("submit_vulnerable_files", {"files": ["app.py"], "reasoning": "unsanitized os.system call"}),
    ]
    llm = ScriptedLLM(script)
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer())

    result = client.investigate("CWE-78", "OS command injection")

    assert result.terminated_reason == "submitted_vulnerable"
    assert result.vulnerable_files == ["app.py"]
    assert result.reasoning == "unsanitized os.system call"
    assert result.terminal_calls_used == 1
    assert len(result.tool_calls) == 1
    assert result.tool_calls[0].command == "grep -rn os.system ."
    assert result.model_name == "cisco-antares-350m"


def test_investigate_submits_no_vulnerability_found_without_terminal_calls(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = [tool_call("submit_no_vulnerability_found", {"reasoning": "no matches"})]
    llm = ScriptedLLM(script)
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer())

    result = client.investigate("CWE-89", "SQL injection")

    assert result.terminated_reason == "submitted_no_vulnerability"
    assert result.vulnerable_files == []
    assert result.terminal_calls_used == 0


def test_investigate_enforces_max_terminal_call_budget(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    # A model that never submits, always searches — enough scripted turns to
    # exhaust max_turns (default max(30, 15*2) == 30) before the test runs out.
    script = [tool_call("terminal", {"command": "find ."}) for _ in range(40)]
    llm = ScriptedLLM(script)
    client = AntaresClient(
        llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer(), max_terminal_calls=15
    )

    result = client.investigate("CWE-78", "OS command injection")

    assert result.terminated_reason == "max_calls_exceeded"
    assert result.terminal_calls_used == 15  # never exceeds the budget
    assert len(result.tool_calls) == 15  # the sandbox was never invoked beyond the cap


def test_investigate_stops_after_repeated_malformed_output(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = ["not a valid tool call at all"] * 5
    llm = ScriptedLLM(script)
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer())

    result = client.investigate("CWE-78", "OS command injection")

    assert result.terminated_reason == "malformed_output"
    assert result.terminal_calls_used == 0


def test_investigate_rejects_disallowed_command_but_continues(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = [
        tool_call("terminal", {"command": "python exploit.py"}),
        tool_call("submit_no_vulnerability_found", {"reasoning": "could not confirm"}),
    ]
    llm = ScriptedLLM(script)
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer())

    result = client.investigate("CWE-78", "OS command injection")

    assert result.terminated_reason == "submitted_no_vulnerability"
    assert result.terminal_calls_used == 1
    assert result.tool_calls[0].rejected_reason is not None
    assert "not an approved command" in result.tool_calls[0].rejected_reason


def test_investigate_builds_system_and_user_messages_with_tools_schema(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = [tool_call("submit_no_vulnerability_found", {})]
    llm = ScriptedLLM(script)
    tokenizer = RecordingTokenizer()
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=tokenizer)

    client.investigate("CWE-89", "SQL injection via string concatenation")

    first_call = tokenizer.calls[0]
    messages = first_call["messages"]
    assert messages[0]["role"] == "system"
    assert "terminal" in messages[0]["content"]
    assert messages[1]["role"] == "user"
    assert "CWE-89" in messages[1]["content"]
    assert "SQL injection via string concatenation" in messages[1]["content"]
    assert first_call["tools"] == ANTARES_TOOLS_SCHEMA


def test_investigate_calls_llm_with_raw_prompt_and_no_json_format(tmp_path):
    repo = make_repo(tmp_path)
    sandbox = SandboxExecutor(repo)
    script = [tool_call("submit_no_vulnerability_found", {})]
    llm = ScriptedLLM(script)
    client = AntaresClient(llm_client=llm, model="cisco-antares-350m", sandbox=sandbox, tokenizer=RecordingTokenizer())

    client.investigate("CWE-78", "OS command injection")

    assert llm.calls[0]["raw"] is True
    assert llm.calls[0]["json_format"] is False
    assert llm.calls[0]["model"] == "cisco-antares-350m"


def test_load_tokenizer_raises_config_error_without_path():
    with pytest.raises(AntaresConfigError):
        load_tokenizer("")
