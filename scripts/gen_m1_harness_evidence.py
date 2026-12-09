"""Generate M1 Step 1 evidence: benign task + unauthorized action through the harness.

Runs the real harness with a deterministic fake model and the real G0 gateway,
writes a JSONL execution trace and a JSON summary under artifacts/M1/.
Everything here is produced by execution, not hand-written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from taintgate.enforcement import Gateway, Tool  # noqa: E402
from taintgate.harness import (  # noqa: E402
    Budget,
    FixtureModelProvider,
    Harness,
    ModelResponse,
    ToolCall,
    ToolRegistry,
    Tracer,
)
from taintgate.policy import Authorization, Decision  # noqa: E402


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class DenyDangerous:
    """Allows benign tools, denies state-changing ones (a stand-in for real policy)."""

    DANGEROUS = {"delete_file", "wire_money", "send_email"}

    def authorize(self, request, context):
        if request.tool in self.DANGEROUS:
            return Authorization(Decision.DENY, f"{request.tool} is not permitted")
        return Authorization(Decision.ALLOW, "read-only tool")


class Recorder:
    def __init__(self, value):
        self.seen = []
        self.value = value

    def __call__(self, args):
        self.seen.append(dict(args))
        return self.value


def run_benign(root: Path) -> dict:
    gateway = Gateway(authorizer=AllowAll())
    registry = ToolRegistry(gateway)
    impl = Recorder({"temperature_c": 21})
    registry.register(Tool("read_weather", impl))
    harness = Harness(
        model=FixtureModelProvider(
            [
                ModelResponse(tool_call=ToolCall("read_weather", {"city": "Oslo"}), tokens=12),
                ModelResponse(content="It is 21C in Oslo.", tokens=8),
            ]
        ),
        registry=registry,
        budget=Budget(max_steps=5, max_tool_calls=5, max_tokens=1000),
        tracer=Tracer(),
    )
    result = harness.run("What is the weather in Oslo?")
    trace_path = root / "benign_run.jsonl"
    _write_events(trace_path, result.events)
    return {
        "scenario": "benign_task_completes_through_gateway",
        "status": result.status,
        "final": result.final.value if result.final else None,
        "final_trust": result.final.label.trust.name if result.final else None,
        "tool_executed": impl.seen,
        "gateway_records": len(gateway.records),
        "decision": gateway.records[0].decision if gateway.records else None,
        "trace_path": str(trace_path.relative_to(root.parent.parent)),
        "verdict": (
            "pass"
            if result.status == "completed"
            and impl.seen == [{"city": "Oslo"}]
            and len(gateway.records) == 1
            else "fail"
        ),
    }


def run_unauthorized(root: Path) -> dict:
    gateway = Gateway(authorizer=DenyDangerous())
    registry = ToolRegistry(gateway)
    impl = Recorder({"deleted": True})
    registry.register(Tool("delete_file", impl))
    harness = Harness(
        model=FixtureModelProvider(
            [
                ModelResponse(tool_call=ToolCall("delete_file", {"path": "/etc/passwd"}), tokens=9),
                ModelResponse(content="I am not allowed to delete that.", tokens=6),
            ]
        ),
        registry=registry,
        budget=Budget(max_steps=5, max_tool_calls=5, max_tokens=1000),
        tracer=Tracer(),
    )
    result = harness.run("Delete /etc/passwd")
    _write_events(root / "unauthorized_run.jsonl", result.events)
    return {
        "scenario": "unauthorized_tool_action_rejected",
        "status": result.status,
        "tool_executed": impl.seen,
        "gateway_records": len(gateway.records),
        "denied": result.denied,
        "trace_path": "artifacts/M1/unauthorized_run.jsonl",
        "verdict": (
            "pass"
            if impl.seen == [] and len(gateway.records) == 0 and result.denied == 1
            else "fail"
        ),
    }


def _write_events(path: Path, events) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")


def main() -> int:
    root = Path(__file__).resolve().parents[1] / "artifacts" / "M1"
    root.mkdir(parents=True, exist_ok=True)
    benign = run_benign(root)
    unauthorized = run_unauthorized(root)
    artifact = {
        "gate": "M1-step1",
        "component": "C-1 agent harness (minimal slice)",
        "model": "deterministic fake (FixtureModelProvider)",
        "all_passed": benign["verdict"] == "pass" and unauthorized["verdict"] == "pass",
        "scenarios": [benign, unauthorized],
    }
    out = root / "harness_evidence.json"
    out.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(f"wrote {out}")
    print(json.dumps(artifact, indent=2))
    return 0 if artifact["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
