"""The natural-language SOC analyst (issue #104).

The tests that matter most here are the negative ones. A chatbot that sounds
like a SOC analyst while inventing alert IDs is worse than no chatbot, so the
agent's contract is: anything it says about Heimdall's state came from a tool,
and a failure is reported rather than smoothed over.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from src.cli.session import Conversation
from src.soc_agent.agent import (
    LLM_UNAVAILABLE,
    NO_LLM_CONFIGURED,
    SOCAnalystAgent,
    _extract_json,
)
from src.soc_agent.tools import Tool, ToolRegistry, build_registry

UTC = timezone.utc


class StubLLM:
    """Returns queued responses in order; records every prompt it saw."""

    def __init__(self, responses: list[str] | None = None, fail: Exception | None = None) -> None:
        self.responses = list(responses or [])
        self.fail = fail
        self.prompts: list[str] = []

    def generate(self, prompt: str, model: str, **kwargs):
        self.prompts.append(prompt)
        if self.fail is not None:
            raise self.fail

        class _R:
            def __init__(self, text: str) -> None:
                self.response = text

        return _R(self.responses.pop(0) if self.responses else "")


def registry_with(**handlers) -> ToolRegistry:
    registry = ToolRegistry()
    for name, handler in handlers.items():
        registry.register(
            Tool(name=name, description=f"test tool {name}", arguments={"arg": "optional"}, handler=handler)
        )
    return registry


# --------------------------------------------------------------------------- #
# JSON extraction                                                              #
# --------------------------------------------------------------------------- #


class TestJSONExtraction:
    def test_plain_json(self) -> None:
        assert _extract_json('{"tool": "list_alerts"}') == {"tool": "list_alerts"}

    def test_json_wrapped_in_prose(self) -> None:
        """Small models wrap output often enough that failing would be wrong."""
        assert _extract_json('Sure!\n```json\n{"tool": "get_alert"}\n```') == {"tool": "get_alert"}

    @pytest.mark.parametrize("text", ["", "   ", "no json here", "[1,2,3]", None])
    def test_unusable_output_is_none(self, text) -> None:
        assert _extract_json(text) is None


# --------------------------------------------------------------------------- #
# Availability                                                                 #
# --------------------------------------------------------------------------- #


class TestAvailability:
    def test_without_a_model_the_agent_says_so(self) -> None:
        reply = SOCAnalystAgent(llm_client=None).ask("what happened?")
        assert reply.text == NO_LLM_CONFIGURED
        assert reply.used_llm is False

    def test_an_unreachable_model_does_not_raise(self) -> None:
        """The REPL must stay usable when the model is down."""
        agent = SOCAnalystAgent(llm_client=StubLLM(fail=ConnectionError("refused")))
        reply = agent.ask("what happened?")
        assert reply.text == LLM_UNAVAILABLE
        assert reply.used_llm is False

    def test_a_failed_turn_is_not_remembered(self) -> None:
        """A follow-up should not be answered in the context of an error."""
        agent = SOCAnalystAgent(llm_client=StubLLM(fail=TimeoutError("slow")))
        agent.ask("what happened?")
        assert agent.conversation.turns == []

    def test_empty_input_is_handled_without_calling_the_model(self) -> None:
        llm = StubLLM()
        reply = SOCAnalystAgent(llm_client=llm).ask("   ")
        assert llm.prompts == []
        assert reply.used_llm is False


# --------------------------------------------------------------------------- #
# Tool routing                                                                 #
# --------------------------------------------------------------------------- #


class TestToolRouting:
    def test_a_selected_tool_is_invoked_and_its_data_reaches_the_answer_prompt(self) -> None:
        registry = registry_with(list_alerts=lambda arg=None: [{"id": "alert-7", "severity": "high"}])
        llm = StubLLM(['{"tool": "list_alerts"}', "One high-severity alert: alert-7."])
        agent = SOCAnalystAgent(llm_client=llm, registry=registry)

        reply = agent.ask("show me the latest high severity alerts")

        assert reply.tool_calls == ["list_alerts()"]
        assert reply.grounded is True
        assert "alert-7" in llm.prompts[1], "tool output was not given to the answering step"

    def test_arguments_are_passed_through(self) -> None:
        seen: dict = {}

        def tool(arg=None):
            seen["arg"] = arg
            return "ok"

        llm = StubLLM(['{"tool": "t", "arguments": {"arg": "high"}}', "done"])
        SOCAnalystAgent(llm_client=llm, registry=registry_with(t=tool)).ask("q")
        assert seen["arg"] == "high"

    def test_no_tool_means_no_tool_call(self) -> None:
        llm = StubLLM(['{"tool": null}', "A brute-force attack is repeated login attempts."])
        reply = SOCAnalystAgent(llm_client=llm, registry=registry_with(t=lambda arg=None: "x")).ask(
            "what is a brute force attack?"
        )
        assert reply.tool_calls == []
        assert reply.grounded is False

    def test_a_hallucinated_tool_name_is_refused(self) -> None:
        """An invented tool name is not licence to improvise."""
        called = []
        registry = registry_with(real_tool=lambda arg=None: called.append(1))
        llm = StubLLM(['{"tool": "delete_everything"}', "I cannot do that."])

        reply = SOCAnalystAgent(llm_client=llm, registry=registry).ask("delete all alerts")

        assert called == []
        assert reply.tool_calls == []

    def test_unparseable_routing_output_degrades_to_no_tool(self) -> None:
        llm = StubLLM(["I think maybe you want alerts?", "Could you clarify?"])
        reply = SOCAnalystAgent(llm_client=llm, registry=registry_with(t=lambda arg=None: "x")).ask("q")
        assert reply.tool_calls == []
        assert reply.text == "Could you clarify?"

    def test_routing_is_skipped_entirely_when_no_tools_exist(self) -> None:
        llm = StubLLM(["General answer."])
        SOCAnalystAgent(llm_client=llm, registry=ToolRegistry()).ask("what is phishing?")
        assert len(llm.prompts) == 1, "a tool-routing call was made with no tools available"


# --------------------------------------------------------------------------- #
# Grounding and safety                                                         #
# --------------------------------------------------------------------------- #


class TestGrounding:
    def test_the_answer_prompt_states_the_observation_constraint(self) -> None:
        registry = registry_with(get_system_status=lambda arg=None: {"alerts_stored": 3})
        llm = StubLLM(['{"tool": "get_system_status"}', "Three alerts are stored."])
        SOCAnalystAgent(llm_client=llm, registry=registry).ask("how many alerts?")

        answer_prompt = llm.prompts[1]
        assert "ONLY facts" in answer_prompt
        assert "Never invent" in answer_prompt

    def test_without_tools_the_model_is_forbidden_from_describing_state(self) -> None:
        """The dangerous case: a state question that retrieved nothing."""
        llm = StubLLM(['{"tool": null}', "I would need to check."])
        SOCAnalystAgent(llm_client=llm, registry=registry_with(t=lambda arg=None: "x")).ask(
            "how many investigations are running?"
        )

        answer_prompt = llm.prompts[1]
        assert "No Heimdall data was retrieved" in answer_prompt
        assert "Do not state anything about this system" in answer_prompt

    def test_a_failing_tool_is_reported_as_failed_not_as_empty(self) -> None:
        """An empty result reads as 'nothing is wrong'; a failure must not."""
        def broken(arg=None):
            raise RuntimeError("database is locked")

        llm = StubLLM(['{"tool": "t"}', "The lookup failed."])
        reply = SOCAnalystAgent(llm_client=llm, registry=registry_with(t=broken)).ask("status?")

        assert reply.tool_results[0].ok is False
        assert reply.grounded is False
        assert "FAILED" in llm.prompts[1]
        assert "database is locked" in llm.prompts[1]

    def test_the_system_prompt_forbids_fabrication(self) -> None:
        llm = StubLLM(["ok"])
        SOCAnalystAgent(llm_client=llm, registry=ToolRegistry()).ask("hello")
        prompt = llm.prompts[0]
        assert "Never invent alerts" in prompt
        assert "Observed" in prompt and "Inferred" in prompt and "Unknown" in prompt
        assert "do not help build attacks" in prompt.lower()


# --------------------------------------------------------------------------- #
# Conversation context                                                         #
# --------------------------------------------------------------------------- #


class TestConversationContext:
    def test_turns_are_recorded_and_fed_back(self) -> None:
        # Empty registry: routing is skipped, so one call per turn.
        llm = StubLLM(["It was a brute-force attempt.", "Because of repeated failures."])
        agent = SOCAnalystAgent(llm_client=llm, registry=ToolRegistry())

        agent.ask("what happened with alert-1?")
        agent.ask("why?")

        assert len(agent.conversation.turns) == 2
        follow_up_prompt = llm.prompts[-1]
        assert "brute-force attempt" in follow_up_prompt, "follow-up lost the prior answer"

    def test_context_is_bounded(self) -> None:
        """Unbounded history drags a small model toward stale topics."""
        llm = StubLLM()
        agent = SOCAnalystAgent(
            llm_client=llm, registry=ToolRegistry(), conversation=Conversation(max_turns=3)
        )
        for i in range(6):
            llm.responses = [f"answer {i}"]
            agent.ask(f"question {i}")

        assert len(agent.conversation.turns) == 3
        assert agent.conversation.turns[0].question == "question 3"

    def test_reset_clears_context(self) -> None:
        llm = StubLLM(["answer"])
        agent = SOCAnalystAgent(llm_client=llm, registry=ToolRegistry())
        agent.ask("q")
        agent.reset()
        assert agent.conversation.turns == []


# --------------------------------------------------------------------------- #
# Registry construction                                                        #
# --------------------------------------------------------------------------- #


class TestRegistryConstruction:
    def test_tools_are_only_registered_when_backed_by_a_capability(self) -> None:
        """A tool that always fails invites the model to work around it."""
        bare = build_registry()
        assert "list_alerts" not in bare
        assert "lookup_ip" not in bare
        # These need nothing beyond the session itself.
        assert "get_system_status" in bare
        assert "get_investigation" in bare

    def test_alert_tools_appear_with_a_store(self) -> None:
        class FakeStore:
            def recent(self, limit=5, severity=None):
                return []

            def get(self, alert_id):
                return None

            def count(self):
                return 0

            def find_related(self, **kwargs):
                return []

        registry = build_registry(alert_store=FakeStore())
        assert {"list_alerts", "get_alert", "correlate_alert"} <= set(registry.names)
        assert "investigate_alert" not in registry, "investigation needs a runner too"

    def test_the_catalog_lists_every_tool_with_its_arguments(self) -> None:
        registry = build_registry()
        catalog = registry.catalog()
        for name in registry.names:
            assert name in catalog
