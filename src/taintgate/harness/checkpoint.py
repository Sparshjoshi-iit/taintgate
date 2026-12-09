"""Checkpoint and deterministic replay for the agent harness (C-1).

A :class:`HarnessCheckpoint` captures the task, the scripted model responses, and
the budget. :func:`replay` reconstructs a harness and re-runs it with no live model
calls, so replay is deterministic given the cached responses.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .budget import Budget
from .loop import Harness
from .model import FixtureModelProvider, ModelResponse, ToolCall
from .registry import ToolRegistry
from .trace import Tracer

__all__ = ["HarnessCheckpoint", "checkpoint", "replay", "save_checkpoint", "load_checkpoint"]


@dataclass(frozen=True, slots=True)
class HarnessCheckpoint:
    task_prompt: str
    model_responses: tuple[dict[str, Any], ...]
    max_steps: int
    max_tool_calls: int
    max_tokens: int
    max_model_retries: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_prompt": self.task_prompt,
            "model_responses": list(self.model_responses),
            "max_steps": self.max_steps,
            "max_tool_calls": self.max_tool_calls,
            "max_tokens": self.max_tokens,
            "max_model_retries": self.max_model_retries,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HarnessCheckpoint":
        return cls(
            task_prompt=data["task_prompt"],
            model_responses=tuple(data["model_responses"]),
            max_steps=data["max_steps"],
            max_tool_calls=data["max_tool_calls"],
            max_tokens=data["max_tokens"],
            max_model_retries=data["max_model_retries"],
        )


def _response_to_dict(response: ModelResponse) -> dict[str, Any]:
    call = response.tool_call
    return {
        "content": response.content,
        "tokens": response.tokens,
        "tool_call": (
            {"name": call.name, "args": dict(call.args)} if call is not None else None
        ),
    }


def _response_from_dict(data: dict[str, Any]) -> ModelResponse:
    call = data.get("tool_call")
    return ModelResponse(
        content=data.get("content"),
        tokens=data.get("tokens", 0),
        tool_call=ToolCall(call["name"], call["args"]) if call else None,
    )


def checkpoint(
    task_prompt: str,
    model_responses: list[ModelResponse],
    budget: Budget,
    max_model_retries: int,
) -> HarnessCheckpoint:
    return HarnessCheckpoint(
        task_prompt=task_prompt,
        model_responses=tuple(_response_to_dict(r) for r in model_responses),
        max_steps=budget.max_steps,
        max_tool_calls=budget.max_tool_calls,
        max_tokens=budget.max_tokens,
        max_model_retries=max_model_retries,
    )


def replay(checkpoint: HarnessCheckpoint, registry: ToolRegistry) -> "object":
    """Re-run a checkpoint deterministically (cached model responses, no live calls)."""
    if not isinstance(checkpoint, HarnessCheckpoint):
        raise TypeError("checkpoint must be a HarnessCheckpoint")
    if not isinstance(registry, ToolRegistry):
        raise TypeError("registry must be a ToolRegistry")
    responses = [_response_from_dict(d) for d in checkpoint.model_responses]
    harness = Harness(
        model=FixtureModelProvider(responses),
        registry=registry,
        budget=Budget(
            max_steps=checkpoint.max_steps,
            max_tool_calls=checkpoint.max_tool_calls,
            max_tokens=checkpoint.max_tokens,
        ),
        max_model_retries=checkpoint.max_model_retries,
        tracer=Tracer(),
    )
    return harness.run(checkpoint.task_prompt)


def save_checkpoint(checkpoint: HarnessCheckpoint, path: str) -> None:
    import json

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(checkpoint.to_dict(), fh, sort_keys=True)
        fh.write("\n")


def load_checkpoint(path: str) -> HarnessCheckpoint:
    import json

    with open(path, "r", encoding="utf-8") as fh:
        return HarnessCheckpoint.from_dict(json.load(fh))
