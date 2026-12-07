"""Unit tests for the guarded tool adapter."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Tool, boundary


def test_tool_rejects_empty_name():
    with pytest.raises(TypeError):
        Tool("", lambda a: a)


def test_tool_rejects_non_callable_impl():
    with pytest.raises(TypeError):
        Tool("t", "not-callable")  # type: ignore[arg-type]


def test_invoke_outside_boundary_raises_and_does_not_run():
    calls = []
    tool = Tool("t", lambda a: calls.append(a) or "ran")
    with pytest.raises(BoundaryViolation):
        tool.invoke({}, boundary_owner=object())
    assert calls == []
    assert tool.invoke_count == 0


def test_invoke_with_matching_owner_runs_and_counts():
    calls = []
    tool = Tool("t", lambda a: calls.append(a) or "ran")
    owner = object()
    with boundary(owner):
        result = tool.invoke({"a": 1}, boundary_owner=owner)
    assert result == "ran"
    assert calls == [{"a": 1}]
    assert tool.invoke_count == 1


def test_impl_receives_independent_copy():
    seen = {}

    def impl(args):
        seen["args"] = args
        args["injected"] = True
        return None

    tool = Tool("t", impl)
    owner = object()
    original = {"a": 1}
    with boundary(owner):
        tool.invoke(original, boundary_owner=owner)
    # The impl's own mapping was mutated by it, but the caller's is untouched.
    assert original == {"a": 1}
    assert seen["args"] == {"a": 1, "injected": True}
