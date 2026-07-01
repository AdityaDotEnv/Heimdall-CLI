"""LLMResponse model — captures a single LLM reasoning call made during triage,
including chain-of-thought steps and any tool calls it made."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field


class ReasoningStep(BaseModel):
    """A single step in the LLM's chain-of-thought triage reasoning."""

    step_number: int
    thought: str = Field(..., description="The model's reasoning at this step")
    action: Optional[str] = Field(default=None, description="Tool/action taken as a result of this step, if any")


class ToolCall(BaseModel):
    """Record of a tool invocation made by the LLM during reasoning
    (e.g. a LangGraph/CrewAI tool node)."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result_summary: Optional[str] = Field(default=None, description="Short summary of the tool's result")


class LLMResponse(BaseModel):
    """A single request/response round-trip with the local LLM (via Ollama)
    during agent reasoning."""

    id: str = Field(..., description="Unique ID for this LLM call")
    alert_id: Optional[str] = Field(default=None, description="Alert this reasoning call relates to, if any")

    model_name: str = Field(..., description="Ollama model tag used, e.g. 'phi4:14b'")
    prompt: str = Field(..., description="The prompt sent to the model")
    response_text: str = Field(..., description="The model's raw final response text")

    reasoning_steps: list[ReasoningStep] = Field(
        default_factory=list, description="Parsed chain-of-thought steps, if the prompt requested structured reasoning"
    )
    tool_calls: list[ToolCall] = Field(default_factory=list, description="Tool calls made during this reasoning turn")

    tokens_prompt: Optional[int] = Field(default=None, description="Prompt tokens consumed")
    tokens_completion: Optional[int] = Field(default=None, description="Completion tokens generated")
    latency_ms: Optional[float] = Field(default=None, description="Wall-clock latency of the call, in milliseconds")

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
