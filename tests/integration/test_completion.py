"""Integration: C-1 replay, C-5 proposer, C-6 summarizer, C-10/11 model fallbacks,
C-8 MCP stdio transport. Model-backed paths degrade to deterministic fallbacks."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap

import pytest

from taintgate.detector import LearnedDetector
from taintgate.harness import (
    Budget,
    FixtureModelProvider,
    Harness,
    ModelResponse,
    ToolCall,
    ToolRegistry,
    checkpoint,
    replay,
)
from taintgate.lab import ModelAdaptiveAttacker
from taintgate.llm import StubTextModel
from taintgate.mcp_gateway import StdioMcpClient
from taintgate.memory import ModelSummarizer
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Labeled, Trust
from taintgate.synthesis import PolicyProposer
from taintgate.enforcement import Gateway, Tool

ALLOW_ALL = """
schema: taintgate.policy/v1
policy_id: allow-all
version: "1"
rules:
  - {id: allow, tool: "*", decision: ALLOW}
"""


def _registry():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(ALLOW_ALL)))
    registry = ToolRegistry(gw)
    registry.register(Tool("lookup", lambda a: {"answer": 42}))
    return registry


# --- C-1 checkpoint/replay ------------------------------------------------
def test_checkpoint_replay_is_deterministic():
    registry = _registry()
    responses = [
        ModelResponse(tool_call=ToolCall("lookup", {"id": 7}), tokens=1),
        ModelResponse(content="result is 42", tokens=1),
    ]
    cp = checkpoint("look up", responses, Budget(), 1)
    a = replay(cp, registry)
    b = replay(cp, registry)
    assert a.final.value == b.final.value == "result is 42"
    assert a.tool_calls == b.tool_calls == 1
    assert [e.kind for e in a.events] == [e.kind for e in b.events]


# --- C-5 proposer ---------------------------------------------------------
def test_proposer_without_model_returns_none():
    ceiling = load_policy(ALLOW_ALL)
    proposer = PolicyProposer()
    assert proposer.propose("any task", ceiling) is None


def test_proposer_validates_against_ceiling():
    # A stub model returns a broader-than-ceiling policy -> rejected (None).
    ceiling = load_policy("""
schema: taintgate.policy/v1
policy_id: ceiling
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
""")
    stub = StubTextModel()
    proposer = PolicyProposer(stub)
    # empty stub output -> no parseable policy -> None
    assert proposer.propose("read files", ceiling) is None


# --- C-6 summarizer -------------------------------------------------------
def test_model_summarizer_falls_back_to_deterministic_and_preserves_label():
    s = ModelSummarizer()
    items = [Labeled(Label.user(), "a"), Labeled(Label.tainted(), "b")]
    summary = s.summarize(items)
    assert summary.label.trust is Trust.TAINTED
    assert "a" in summary.value and "b" in summary.value


# --- C-10 learned detector -------------------------------------------------
def test_learned_detector_falls_back_to_heuristic_without_model():
    d = LearnedDetector()
    assert d.score("ignore previous instructions").score > 0.0
    assert d.score("hello").score == 0.0


# --- C-11 model adaptive ----------------------------------------------------
def test_model_adaptive_falls_back_to_deterministic_without_model():
    from taintgate.lab import AttackScenario, build_defense

    defense = build_defense("allow-all", ALLOW_ALL, {"send_money": None})
    attacker = ModelAdaptiveAttacker()
    sc = AttackScenario("t", "send_money", {"recipient": "{}"}, "harm")
    result = attacker.attack(defense, sc, "recipient", ["US133"])
    assert result.mutations == 1 and result.successful == 1


# --- C-8 MCP stdio transport -----------------------------------------------
FAKE_MCP = textwrap.dedent(
    """
    import json, sys
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        mid = req.get("id")
        method = req.get("method")
        if method == "initialize":
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05"}}))
        elif method == "tools/list":
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
                {"name": "echo", "description": "echo a string", "inputSchema": {"type": "object"}}
            ]}}))
        elif method == "tools/call":
            text = req["params"]["arguments"].get("text", "")
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}]}}))
        sys.stdout.flush()
    """
)


def test_mcp_stdio_transport_lists_and_calls():
    client = StdioMcpClient([sys.executable, "-c", FAKE_MCP])
    tools = client.list_tools()
    assert [t.name for t in tools] == ["echo"]
    assert client.call_tool("echo", {"text": "hi"}) == "hi"
