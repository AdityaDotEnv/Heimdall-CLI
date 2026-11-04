"""Tests for the analyst chat interface.

``test_canonical_queries_snapshot`` is the acceptance test: five canonical
questions, one per intent plus an unclassifiable one, pinned to their expected
classification. It is a snapshot in the sense that changing the signal weights
must not silently change what an analyst's question does.
"""

from __future__ import annotations

import io

import pytest

from src.cli.intents import (
    DECISIVE_MARGIN,
    MIN_SCORE,
    Intent,
    extract_entities,
    parse_intent,
    score_intents,
)
from src.cli.repl import HELP_TEXT, UNKNOWN_REPLY, ChatREPL
from src.cli.session import HISTORY_TURNS, Conversation


class StubLLM:
    def __init__(self, intent: str = "list_alerts", fail: bool = False):
        self.intent, self.fail, self.prompts = intent, fail, []

    def generate(self, prompt, model, **kwargs):
        self.prompts.append(prompt)
        if self.fail:
            raise RuntimeError("ollama unreachable")
        return type("R", (), {"text": '{"intent": "%s"}' % self.intent})()


# --------------------------------------------------------------------------- #
# AC5: snapshot of the canonical queries                                        #
# --------------------------------------------------------------------------- #

CANONICAL: list[tuple[str, Intent]] = [
    ("why was alert-001 flagged?", Intent.EXPLAIN_ALERT),
    ("list the alerts from today", Intent.LIST_ALERTS),
    ("run forensics on /evidence/lab.E01", Intent.RUN_FORENSICS),
    ("summarise the report for alert-001", Intent.SUMMARISE_REPORT),
    ("what is waiting for approval?", Intent.LIST_PENDING),
    ("approve apr-40b4575dd9", Intent.APPROVE_ACTION),
    ("reject that action, it is a known pen test", Intent.REJECT_ACTION),
    ("who approved isolating web-01?", Intent.SHOW_AUDIT),
    ("what is the weather in London", Intent.UNKNOWN),
]


@pytest.mark.parametrize("question,expected", CANONICAL, ids=[q[:24] for q, _ in CANONICAL])
def test_canonical_queries_snapshot(question, expected):
    assert parse_intent(question).intent is expected


def test_canonical_snapshot_covers_every_intent():
    """A snapshot that skipped an intent would let that branch rot unnoticed."""
    assert {expected for _, expected in CANONICAL} == set(Intent)


def test_classification_is_deterministic_across_repeated_calls():
    """The same question must route the same way every time, or the REPL feels
    broken in a way that is very hard to debug."""
    for question, expected in CANONICAL:
        assert {parse_intent(question).intent for _ in range(5)} == {expected}


# --------------------------------------------------------------------------- #
# AC2: intent parsing                                                           #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "question,expected",
    [
        ("explain why this fired", Intent.EXPLAIN_ALERT),
        ("what caused alert-9 to trigger", Intent.EXPLAIN_ALERT),
        ("how many alerts do we have", Intent.LIST_ALERTS),
        ("show me all open alerts", Intent.LIST_ALERTS),
        ("investigate the memory image", Intent.RUN_FORENSICS),
        ("dig into that host", Intent.RUN_FORENSICS),
        ("give me a tl;dr", Intent.SUMMARISE_REPORT),
        ("recap the findings", Intent.SUMMARISE_REPORT),
    ],
)
def test_intent_phrasings(question, expected):
    assert parse_intent(question).intent is expected


def test_scoring_weighs_every_intent_not_just_the_first_match():
    """The intents share vocabulary, so first-match would misroute."""
    scores = score_intents("summarise the forensic report")
    assert scores[Intent.SUMMARISE_REPORT] > 0 and scores[Intent.RUN_FORENSICS] > 0
    assert parse_intent("summarise the forensic report").intent is Intent.SUMMARISE_REPORT


def test_a_weak_question_is_unknown_rather_than_a_guess():
    """Acting on a misread intent costs more than a clarifying question."""
    match = parse_intent("hello there")
    assert match.intent is Intent.UNKNOWN and match.confidence == 0.0
    assert max(match.scores.values()) < MIN_SCORE


def test_empty_input_is_unknown():
    for text in ("", "   ", "\t"):
        assert parse_intent(text).intent is Intent.UNKNOWN


def test_confidence_falls_when_a_question_lights_up_several_intents():
    focused = parse_intent("list the alerts")
    muddled = parse_intent("explain and summarise the forensic findings")
    assert focused.confidence > muddled.confidence


# --- entity extraction --- #


@pytest.mark.parametrize(
    "question,key,value",
    [
        ("why was alert-001 flagged?", "alert_id", "alert-001"),
        ("explain a-77", "alert_id", "a-77"),
        ("why was 001 flagged", "alert_id", "001"),
        ("run forensics on /evidence/lab.E01", "path", "/evidence/lab.E01"),
        ("analyse ./dumps/mem.raw", "path", "./dumps/mem.raw"),
    ],
)
def test_entities_are_extracted(question, key, value):
    assert extract_entities(question).get(key) == value


@pytest.mark.parametrize("question", ["the alert triggered last night", "run the analysis"])
def test_ordinary_words_are_not_mistaken_for_identifiers(question):
    """'alert-001' must capture whole; 'analysis' must not read as an id."""
    assert "alert_id" not in extract_entities(question)


# --- the LLM tie-breaker --- #


def test_the_model_is_not_consulted_when_the_rules_are_decisive():
    llm = StubLLM()
    match = parse_intent("list the alerts from today", llm_client=llm)

    assert match.source == "rules" and match.intent is Intent.LIST_ALERTS
    assert llm.prompts == [], "a decisive rule match must not cost an LLM call"


def test_the_model_breaks_a_tie_the_rules_cannot():
    llm = StubLLM(intent="list_alerts")
    match = parse_intent("anything at all today?", llm_client=llm)

    assert llm.prompts, "the model should have been consulted"
    assert match.intent is Intent.LIST_ALERTS and match.source == "llm"


def test_an_unreachable_model_leaves_the_rules_in_charge():
    match = parse_intent("hello there", llm_client=StubLLM(fail=True))
    assert match.intent is Intent.UNKNOWN and match.source == "rules"


def test_a_nonsense_model_answer_is_ignored():
    match = parse_intent("hello there", llm_client=StubLLM(intent="make_coffee"))
    assert match.intent is Intent.UNKNOWN


# --------------------------------------------------------------------------- #
# AC3: conversation history                                                     #
# --------------------------------------------------------------------------- #


def test_history_keeps_only_the_last_five_turns():
    conversation = Conversation()
    assert conversation.max_turns == HISTORY_TURNS

    for index in range(8):
        conversation.add(f"q{index}", f"a{index}", "list_alerts")

    assert len(conversation) == HISTORY_TURNS
    assert [t.question for t in conversation.turns] == [f"q{i}" for i in range(3, 8)]


def test_history_renders_oldest_first_as_context():
    conversation = Conversation()
    conversation.add("first", "one")
    conversation.add("second", "two")

    context = conversation.as_context()
    assert context.index("first") < context.index("second")


def test_context_truncation_drops_whole_turns_not_half_a_question():
    """A half-quoted question is worse context than one fewer exchange,
    because the model answers the fragment it can see."""
    conversation = Conversation()
    for index in range(5):
        conversation.add(f"question {index} " + "x" * 200, "answer " + "y" * 200)

    context = conversation.as_context(max_chars=500)
    assert context
    assert "question 4" in context, "the newest turn must survive truncation"
    assert context.count("Analyst:") == context.count("Agent:"), "no half turns"


def test_clear_empties_the_window():
    conversation = Conversation()
    conversation.add("q", "a")
    conversation.clear()
    assert len(conversation) == 0 and conversation.as_context() == ""


def test_a_zero_length_window_is_rejected():
    with pytest.raises(ValueError, match="at least 1"):
        Conversation(max_turns=0)


def test_last_intent_supports_follow_up_questions():
    conversation = Conversation()
    assert conversation.last_intent() is None
    conversation.add("list alerts", "...", "list_alerts")
    assert conversation.last_intent() == "list_alerts"


# --------------------------------------------------------------------------- #
# AC4: slash commands                                                           #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("command", ["/exit", "/quit"])
def test_exit_commands_end_the_session(command):
    result = ChatREPL().handle_command(command)
    assert result.handled and result.should_exit


def test_help_lists_every_command():
    result = ChatREPL().handle_command("/help")
    assert result.handled and not result.should_exit
    for command in ("/help", "/clear", "/exit"):
        assert command in result.output


def test_clear_forgets_the_conversation():
    repl = ChatREPL()
    repl.respond("list the alerts")
    assert len(repl.conversation) == 1

    result = repl.handle_command("/clear")

    assert result.handled and len(repl.conversation) == 0
    assert "cleared" in result.output.lower()


def test_history_command_shows_the_context_window():
    repl = ChatREPL()
    assert "No history" in repl.handle_command("/history").output

    repl.respond("list the alerts")
    output = repl.handle_command("/history").output
    assert "list_alerts" in output and "list the alerts" in output


def test_an_unknown_command_is_reported_not_treated_as_a_question():
    result = ChatREPL().handle_command("/frobnicate")
    assert result.handled and "Unknown command" in result.output


def test_ordinary_input_is_not_a_command():
    assert ChatREPL().handle_command("why was alert-001 flagged?").handled is False


# --------------------------------------------------------------------------- #
# AC1: the loop                                                                 #
# --------------------------------------------------------------------------- #


class _Input:
    """Feeds scripted lines to the REPL in place of a terminal."""

    def __init__(self, lines):
        self.lines = iter(lines)

    def __call__(self):
        try:
            return next(self.lines)
        except StopIteration:
            raise EOFError


def run_repl(lines, **kwargs) -> str:
    repl = ChatREPL(use_prompt_toolkit=False, **kwargs)
    repl._read = _Input(lines)
    out = io.StringIO()
    repl.run(stream=out)
    return out.getvalue()


def test_the_loop_answers_questions_until_exit():
    output = run_repl(["why was alert-001 flagged?", "list the alerts", "/exit"])

    assert "explain_alert" in output and "list_alerts" in output
    assert output.rstrip().endswith("Goodbye.")


def test_end_of_input_exits_cleanly():
    """Ctrl-D is how people leave a REPL; it is not an error."""
    assert "Goodbye." in run_repl(["list the alerts"])


def test_an_interrupt_exits_cleanly():
    def interrupt():
        raise KeyboardInterrupt

    repl = ChatREPL(use_prompt_toolkit=False)
    repl._read = interrupt
    out = io.StringIO()
    assert repl.run(stream=out) == 0
    assert "Goodbye." in out.getvalue()


def test_blank_lines_are_skipped():
    output = run_repl(["", "   ", "list the alerts", "/exit"])
    assert output.count("list_alerts") == 1


def test_an_unclassifiable_question_gets_guidance_not_a_guess():
    output = run_repl(["what is the weather", "/exit"])
    assert UNKNOWN_REPLY.split(".")[0] in output


# --- dispatch --- #


def test_handlers_receive_the_match_and_the_conversation():
    seen = {}

    def handler(match, conversation):
        seen["intent"] = match.intent
        seen["alert_id"] = match.entities.get("alert_id")
        seen["turns"] = len(conversation)
        return "handled"

    repl = ChatREPL(handlers={Intent.EXPLAIN_ALERT: handler}, use_prompt_toolkit=False)
    assert repl.respond("why was alert-001 flagged?") == "handled"
    assert seen == {"intent": Intent.EXPLAIN_ALERT, "alert_id": "alert-001", "turns": 0}


def test_a_failing_handler_does_not_end_the_session():
    def broken(match, conversation):
        raise RuntimeError("forensics unavailable")

    output = run_repl(
        ["run forensics on /evidence/lab.E01", "list the alerts", "/exit"],
        handlers={Intent.RUN_FORENSICS: broken},
    )

    assert "forensics unavailable" in output
    assert "list_alerts" in output, "the session continued after the failure"


def test_every_turn_is_recorded_with_its_intent():
    repl = ChatREPL(use_prompt_toolkit=False)
    repl.respond("list the alerts")
    repl.respond("why was alert-001 flagged?")

    assert [t.intent for t in repl.conversation.turns] == ["list_alerts", "explain_alert"]


def test_default_handlers_describe_themselves_without_wired_services():
    """A fresh checkout has no models or images; the REPL must still be
    explorable rather than refusing to start."""
    for question in (q for q, i in CANONICAL if i is not Intent.UNKNOWN):
        answer = ChatREPL(use_prompt_toolkit=False).respond(question)
        assert "would" in answer and "wired" in answer


def test_prompt_toolkit_absence_falls_back_to_readline(monkeypatch):
    """The REPL is the operator's way in; a missing convenience library must
    not be what stops it opening."""
    import builtins

    real_import = builtins.__import__

    def no_prompt_toolkit(name, *args, **kwargs):
        if name.startswith("prompt_toolkit"):
            raise ImportError("not installed")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_prompt_toolkit)
    monkeypatch.setattr("builtins.input", lambda prompt="": "/exit")

    repl = ChatREPL(use_prompt_toolkit=True)
    assert repl._read() == "/exit"
    assert repl.use_prompt_toolkit is False, "the fallback must be permanent, not per-line"


def test_piped_input_falls_back_instead_of_being_silently_discarded(monkeypatch):
    """prompt_toolkit does not raise on a non-TTY: it warns and yields empty
    strings, so `echo ... | python -m src.cli` produced no output at all."""
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda prompt="": "list the alerts")

    repl = ChatREPL(use_prompt_toolkit=True)
    assert repl._read() == "list the alerts"
    assert repl.use_prompt_toolkit is False
