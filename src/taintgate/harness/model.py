"""Model provider contract and a deterministic fixture provider for tests.

No network and no real model is used here: ``FixtureModelProvider`` replays a
scripted list of responses so the harness is fully deterministic. A real provider
would implement the same ``ModelProvider`` protocol.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

__all__ = [
    "ToolCall",
    "ModelResponse",
    "ModelProvider",
    "ModelProtocolError",
    "ModelExhausted",
    "FixtureModelProvider",
]


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A model's request to invoke ``name`` with JSON-native ``args``."""

    name: str
    args: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("tool call name must be a non-empty str")
        if not isinstance(self.args, Mapping):
            raise TypeError("tool call args must be a mapping")


@dataclass(frozen=True, slots=True)
class ModelResponse:
    """Exactly one of a final ``content`` answer or a ``tool_call``."""

    content: str | None = None
    tool_call: ToolCall | None = None
    tokens: int = 0

    def __post_init__(self) -> None:
        if (self.content is None) == (self.tool_call is None):
            raise ModelProtocolError("response must have exactly one of content or tool_call")
        if self.tokens < 0:
            raise TypeError("tokens must be >= 0")


class ModelProtocolError(RuntimeError):
    """Raised when a provider returns a malformed or out-of-contract response."""


class ModelExhausted(RuntimeError):
    """Raised by a scripted provider when it has no responses left."""


@runtime_checkable
class ModelProvider(Protocol):
    """Structural contract a model provider must satisfy: ``complete``."""

    def complete(
        self, messages: Sequence[object], tools: Sequence[object]
    ) -> "ModelResponse": ...


class FixtureModelProvider:
    """Replays a fixed, ordered script of ``ModelResponse`` objects."""

    def __init__(self, script: Sequence[ModelResponse]) -> None:
        self._script = list(script)
        self._index = 0
        self.calls: list[dict[str, int]] = []

    @property
    def remaining(self) -> int:
        return len(self._script) - self._index

    def complete(self, messages: Sequence[object], tools: Sequence[object]) -> ModelResponse:
        self.calls.append({"message_count": len(messages), "tool_count": len(tools)})
        if self._index >= len(self._script):
            raise ModelExhausted("fixture script exhausted")
        response = self._script[self._index]
        self._index += 1
        return response
