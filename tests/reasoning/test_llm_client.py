import json

import pytest
import responses

from src.reasoning.llm_client import GenerationResult, LLMClient, LLMClientError

HOST = "http://localhost:11434"


def _ok_body(text="hello", prompt_tokens=10, completion_tokens=5):
    return {"response": text, "prompt_eval_count": prompt_tokens, "eval_count": completion_tokens}


@responses.activate
def test_generate_returns_result_with_token_counts():
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(), status=200)

    client = LLMClient(host=HOST)
    result = client.generate("hi", model="phi4-mini")

    assert isinstance(result, GenerationResult)
    assert result.text == "hello"
    assert result.model == "phi4-mini"
    assert result.prompt_tokens == 10
    assert result.completion_tokens == 5
    assert result.total_tokens == 15
    assert result.retries == 0


@responses.activate
def test_generate_selects_model_per_call():
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(), status=200)

    client = LLMClient(host=HOST)
    client.generate("hi", model="cisco-antares-350m")

    sent = json.loads(responses.calls[0].request.body)
    assert sent["model"] == "cisco-antares-350m"


@responses.activate
def test_generate_retries_on_5xx_then_succeeds():
    responses.add(responses.POST, f"{HOST}/api/generate", status=503)
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(), status=200)

    client = LLMClient(host=HOST, max_retries=2, retry_backoff_seconds=0.001)
    result = client.generate("hi", model="phi4-mini")

    assert result.text == "hello"
    assert result.retries == 1
    assert len(responses.calls) == 2


@responses.activate
def test_generate_does_not_retry_on_4xx():
    responses.add(responses.POST, f"{HOST}/api/generate", status=400, body="bad request")

    client = LLMClient(host=HOST, max_retries=3, retry_backoff_seconds=0.001)
    with pytest.raises(LLMClientError):
        client.generate("hi", model="phi4-mini")

    assert len(responses.calls) == 1  # no retries burned on a client error


@responses.activate
def test_generate_raises_after_exhausting_retries():
    responses.add(responses.POST, f"{HOST}/api/generate", status=503)
    responses.add(responses.POST, f"{HOST}/api/generate", status=503)
    responses.add(responses.POST, f"{HOST}/api/generate", status=503)

    client = LLMClient(host=HOST, max_retries=2, retry_backoff_seconds=0.001)
    with pytest.raises(LLMClientError):
        client.generate("hi", model="phi4-mini")

    assert len(responses.calls) == 3  # 1 initial + 2 retries


@responses.activate
def test_per_call_timeout_and_retry_override_client_defaults():
    responses.add(responses.POST, f"{HOST}/api/generate", status=503)
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(), status=200)

    # Client default is 0 retries; override to 1 for this call only.
    client = LLMClient(host=HOST, max_retries=0, retry_backoff_seconds=0.001)
    result = client.generate("hi", model="phi4-mini", max_retries=1)

    assert result.text == "hello"
    assert len(responses.calls) == 2


@responses.activate
def test_generate_raises_on_missing_response_field():
    responses.add(responses.POST, f"{HOST}/api/generate", json={"eval_count": 1}, status=200)

    client = LLMClient(host=HOST)
    with pytest.raises(LLMClientError):
        client.generate("hi", model="phi4-mini")


@responses.activate
def test_generate_logs_token_usage(caplog):
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(prompt_tokens=42, completion_tokens=7), status=200)

    client = LLMClient(host=HOST)
    with caplog.at_level("INFO"):
        client.generate("hi", model="phi4-mini")

    log_text = "\n".join(r.message for r in caplog.records)
    assert "phi4-mini" in log_text
    assert "42" in log_text
    assert "7" in log_text


@responses.activate
def test_raw_and_json_format_flags_are_forwarded():
    responses.add(responses.POST, f"{HOST}/api/generate", json=_ok_body(), status=200)

    client = LLMClient(host=HOST)
    client.generate("hi", model="phi4-mini", json_format=False, raw=True)

    sent = json.loads(responses.calls[0].request.body)
    assert sent.get("raw") is True
    assert "format" not in sent
