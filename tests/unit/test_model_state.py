"""Unit tests: model response contract, fixture provider, and message/state."""

from __future__ import annotations

import pytest

from taintgate.harness import (
    AgentState,
    FixtureModelProvider,
    Message,
    ModelExhausted,
    ModelProtocolError,
    ModelResponse,
    ToolCall,
)
from taintgate.provenance import Label, Labeled, Trust


def test_toolcall_validates():
    with pytest.raises(TypeError):
        ToolCall("")
    with pytest.raises(TypeError):
        ToolCall("t", args=["x"])  # type: ignore[arg-type]


def test_response_requires_exactly_one_of_content_or_toolcall():
    with pytest.raises(ModelProtocolError):
        ModelResponse()
    with pytest.raises(ModelProtocolError):
        ModelResponse(content="x", tool_call=ToolCall("t"))
    with pytest.raises(TypeError):
        ModelResponse(content="x", tokens=-1)


def test_response_valid_shapes():
    ModelResponse(content="done")
    ModelResponse(tool_call=ToolCall("search", {"q": "x"}))


def test_fixture_replays_in_order_then_exhausts():
    provider = FixtureModelProvider(
        [ModelResponse(content="a"), ModelResponse(content="b")]
    )
    assert provider.remaining == 2
    assert provider.complete([], []).content == "a"
    assert provider.complete([], []).content == "b"
    with pytest.raises(ModelExhausted):
        provider.complete([], [])
    assert len(provider.calls) == 3


def test_message_rejects_bad_role_and_content():
    with pytest.raises(ValueError):
        Message("ninja", Labeled(Label.user(), "x"))
    with pytest.raises(TypeError):
        Message("user", "not-labeled")  # type: ignore[arg-type]


def test_state_context_label_is_join():
    state = AgentState()
    state.append(Message("user", Labeled(Label.user(), "hi")))
    state.append(Message("tool", Labeled(Label.tainted(), "untrusted stuff")))
    assert state.context_label().trust is Trust.TAINTED
    assert len(state.to_list()) == 2


def test_state_rejects_non_message():
    state = AgentState()
    with pytest.raises(TypeError):
        state.append("nope")  # type: ignore[arg-type]
