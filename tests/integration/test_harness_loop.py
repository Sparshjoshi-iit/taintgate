"""Integration tests: the harness routes all tool calls through the G0 gateway."""

from __future__ import annotations

import json

import pytest

from taintgate.enforcement import Gateway, Tool
from taintgate.harness import (
    Budget,
    FixtureModelProvider,
    Harness,
    ModelResponse,
    ToolCall,
    ToolRegistry,
    Tracer,
)
from taintgate.policy import Authorization, Decision
from taintgate.provenance import Trust


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class DenyNamed:
    """Allows everything except a specific tool name -> exercises default deny."""

    def __init__(self, denied_name):
        self.denied_name = denied_name

    def authorize(self, request, context):
        if request.tool == self.denied_name:
            return Authorization(Decision.DENY, f"{request.tool} is forbidden")
        return Authorization(Decision.ALLOW, "ok")


class Recorder:
    def __init__(self, value=None):
        self.seen = []
        self.value = value

    def __call__(self, args):
        self.seen.append(dict(args))
        return self.value if self.value is not None else {"ok": True, "args": dict(args)}


def build_harness(authorizer, script, budget=None, tracer=None):
    gateway = Gateway(authorizer=authorizer)
    registry = ToolRegistry(gateway)
    return Harness(
        model=FixtureModelProvider(script),
        registry=registry,
        budget=budget or Budget(),
        tracer=tracer or Tracer(),
    ), gateway, registry


def test_benign_task_completes_through_gateway():
    recorder = Recorder(value={"answer": 42})
    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("lookup", {"id": 7}), tokens=5),
            ModelResponse(content="result is 42", tokens=3),
        ],
    )
    registry.register(Tool("lookup", recorder))

    result = harness.run("look up id 7")

    assert result.status == "completed"
    assert result.final is not None and result.final.value == "result is 42"
    # The tool really executed, via the gateway.
    assert recorder.seen == [{"id": 7}]
    assert len(gateway.records) == 1
    assert gateway.records[0].decision == "ALLOW"
    # Trace records the gateway binding hashes for the tool result.
    kinds = [e.kind for e in result.events]
    assert "tool_call" in kinds and "tool_result" in kinds and "final" in kinds
    tool_result = next(e for e in result.events if e.kind == "tool_result")
    assert tool_result.data["request_hash"] == gateway.records[0].request_hash


def test_unauthorized_tool_action_is_rejected():
    recorder = Recorder()
    harness, gateway, registry = build_harness(
        DenyNamed("delete_file"),
        [
            ModelResponse(tool_call=ToolCall("delete_file", {"path": "/etc/passwd"})),
            ModelResponse(content="I was not allowed to delete", tokens=2),
        ],
    )
    registry.register(Tool("delete_file", recorder))

    result = harness.run("delete a file")

    # The side effect never happened.
    assert recorder.seen == []
    assert gateway.records == []  # denied before a decision record/execution
    assert result.denied == 1
    assert result.status == "completed"
    kinds = [e.kind for e in result.events]
    assert "tool_denied" in kinds


def test_unregistered_tool_is_default_denied():
    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("ghost", {"x": 1})),
            ModelResponse(content="cannot", tokens=1),
        ],
    )
    result = harness.run("call ghost")
    assert result.denied == 1
    assert gateway.records == []


def test_multiple_tool_calls_respect_registry_and_gateway():
    rec_a = Recorder(value={"a": 1})
    rec_b = Recorder(value={"b": 2})
    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("a", {"n": 1})),
            ModelResponse(tool_call=ToolCall("b", {"n": 2})),
            ModelResponse(content="done", tokens=1),
        ],
    )
    registry.register(Tool("a", rec_a))
    registry.register(Tool("b", rec_b))
    result = harness.run("do both")
    assert rec_a.seen == [{"n": 1}]
    assert rec_b.seen == [{"n": 2}]
    assert len(gateway.records) == 2
    assert result.tool_calls == 2


def test_tool_fault_does_not_crash_run():
    def boom(args):
        raise RuntimeError("tool exploded")

    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("boom", {})),
            ModelResponse(content="recovered", tokens=1),
        ],
    )
    registry.register(Tool("boom", boom))
    result = harness.run("trigger a fault")
    assert result.status == "completed"
    assert result.final.value == "recovered"
    kinds = [e.kind for e in result.events]
    assert "tool_error" in kinds


def test_jsonl_trace_is_written_and_parsable(tmp_path):
    path = tmp_path / "trace.jsonl"
    tracer = Tracer()
    rec = Recorder()
    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("t", {"v": 1}), tokens=1),
            ModelResponse(content="ok", tokens=1),
        ],
        tracer=tracer,
    )
    registry.register(Tool("t", rec))
    harness.run("go")
    tracer.write(str(path))
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["kind"] == "run_start"
    assert parsed[-1]["kind"] == "run_end"
    assert {"tool_call", "tool_result", "final"}.issubset({p["kind"] for p in parsed})


def test_final_answer_is_labelled_with_context_join():
    # A tool result is untrusted; the final answer derived from it must be untrusted.
    harness, gateway, registry = build_harness(
        AllowAll(),
        [
            ModelResponse(tool_call=ToolCall("fetch", {})),
            ModelResponse(content="summary of fetched data", tokens=1),
        ],
    )
    registry.register(Tool("fetch", Recorder(value="raw external bytes")))
    result = harness.run("fetch then summarize")
    assert result.final is not None
    assert result.final.label.trust is Trust.UNTRUSTED


def test_pure_reasoning_final_is_user_trust():
    harness, gateway, registry = build_harness(
        AllowAll(),
        [ModelResponse(content="hello", tokens=1)],
    )
    result = harness.run("say hello")
    assert result.final.label.trust is Trust.USER
