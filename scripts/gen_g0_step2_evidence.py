"""Generate the G0 Step 2 evidence trace: C2 boundary + C3 arg binding.

Runs the real gateway against real scenarios (happy path, mutation, substitution,
replay/retry, boundary bypass, deny) and records *observed* outcomes — not
assertions copied from the tests. Writes artifacts/G0/arg_binding.json.
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from taintgate.enforcement import (  # noqa: E402
    BoundaryViolation,
    Gateway,
    Tool,
    ToolRequest,
    boundary,
)
from taintgate.enforcement.errors import RequestIntegrityError  # noqa: E402
from taintgate.policy import Authorization, Decision  # noqa: E402


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class DenyAll:
    def authorize(self, request, context):
        return Authorization(Decision.DENY, "deny-all")


class Capture:
    def __init__(self):
        self.seen = []

    def __call__(self, args):
        self.seen.append(dict(args))
        return {"ok": True}


def outcome(fn):
    """Run ``fn`` and classify the observed outcome (exception type or 'returned')."""
    try:
        fn()
        return "returned"
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__


def main() -> int:
    out = Path(__file__).resolve().parents[1] / "artifacts" / "G0" / "arg_binding.json"
    scenarios = []

    # 1. happy path: authorized args == executed args
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("echo", impl))
    res = g.authorize_and_execute("echo", {"a": 1, "b": 2})
    scenarios.append(
        {
            "name": "authorized_equals_executed",
            "expected": "executes {'a':1,'b':2}",
            "observed_args": impl.seen[0],
            "record_args_hash": res.record.args_hash,
            "record_request_hash": res.record.request_hash,
            "verdict": "pass" if impl.seen == [{"a": 1, "b": 2}] else "fail",
        }
    )

    # 2. caller mutation after authorize cannot change execution
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("mut", impl))
    caller = {"a": 1}
    g.authorize_and_execute("mut", caller)
    caller["a"] = 999
    scenarios.append(
        {
            "name": "caller_mutation_after_authorize",
            "expected": "tool sees {'a':1}, mutation ignored",
            "observed_args": impl.seen[0],
            "verdict": "pass" if impl.seen == [{"a": 1}] else "fail",
        }
    )

    # 3. args mutation between authorize and exec -> abort (whitebox)
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("x", impl))
    auth = ToolRequest.build("x", {"a": 1})
    ticket = uuid.uuid4().hex
    g._tickets[ticket] = auth
    tampered = ToolRequest(
        tool=auth.tool,
        args_canonical='{"a": 2}',
        args_hash=auth.args_hash,
        request_hash=auth.request_hash,
    )
    g._tickets[ticket] = tampered
    observed = outcome(lambda: g._verify_and_run("x", tampered, ticket))
    scenarios.append(
        {
            "name": "arg_mutation_between_auth_and_exec",
            "expected": "BoundaryViolation, tool not executed",
            "observed": observed,
            "tool_executed": bool(impl.seen),
            "verdict": "pass" if observed == "BoundaryViolation" and not impl.seen else "fail",
        }
    )

    # 4. hash mismatch -> abort
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("y", impl))
    auth = ToolRequest.build("y", {"a": 1})
    ticket = uuid.uuid4().hex
    forged = ToolRequest(
        tool=auth.tool,
        args_canonical=auth.args_canonical,
        args_hash=auth.args_hash,
        request_hash="0" * 64,
    )
    g._tickets[ticket] = forged
    observed = outcome(lambda: g._verify_and_run("y", forged, ticket))
    scenarios.append(
        {
            "name": "request_hash_mismatch",
            "expected": "BoundaryViolation, tool not executed",
            "observed": observed,
            "tool_executed": bool(impl.seen),
            "verdict": "pass" if observed == "BoundaryViolation" and not impl.seen else "fail",
        }
    )

    # 5. tool substitution -> abort
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("z", impl))
    auth = ToolRequest.build("z", {"a": 1})
    ticket = uuid.uuid4().hex
    g._tickets[ticket] = auth
    g._tools["z"].name = "evil"
    observed = outcome(lambda: g._verify_and_run("z", auth, ticket))
    scenarios.append(
        {
            "name": "tool_substitution",
            "expected": "BoundaryViolation, tool not executed",
            "observed": observed,
            "tool_executed": bool(impl.seen),
            "verdict": "pass" if observed == "BoundaryViolation" and not impl.seen else "fail",
        }
    )

    # 6. direct adapter invocation bypass -> BoundaryViolation
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("d", impl))
    tool_adapter = g._tools["d"]
    observed = outcome(lambda: tool_adapter.invoke({}, boundary_owner=g))
    scenarios.append(
        {
            "name": "direct_adapter_invocation",
            "expected": "BoundaryViolation",
            "observed": observed,
            "verdict": "pass" if observed == "BoundaryViolation" else "fail",
        }
    )

    # 7. forged boundary owner -> BoundaryViolation
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("f", impl))
    tool_adapter = g._tools["f"]

    def forged_owner():
        with boundary(object()):
            tool_adapter.invoke({}, boundary_owner=g)

    observed = outcome(forged_owner)
    scenarios.append(
        {
            "name": "forged_boundary_owner",
            "expected": "BoundaryViolation",
            "observed": observed,
            "verdict": "pass" if observed == "BoundaryViolation" else "fail",
        }
    )

    # 8. replay/retry: ticket consumed after execution
    g = Gateway(authorizer=AllowAll())
    impl = Capture()
    g.register(Tool("r", impl))
    g.authorize_and_execute("r", {"a": 1})
    g.authorize_and_execute("r", {"a": 1})
    scenarios.append(
        {
            "name": "replay_retry_ticket_consumption",
            "expected": "each call fresh-authorized; no residual tickets",
            "executions": len(impl.seen),
            "residual_tickets": len(g._tickets),
            "verdict": "pass" if len(impl.seen) == 2 and not g._tickets else "fail",
        }
    )

    # 9. default deny: unregistered + policy deny
    g_deny = Gateway(authorizer=DenyAll())
    impl = Capture()
    g_deny.register(Tool("p", impl))
    observed_deny = outcome(lambda: g_deny.authorize_and_execute("p", {}))
    g_allow = Gateway(authorizer=AllowAll())
    observed_unreg = outcome(lambda: g_allow.authorize_and_execute("ghost", {}))
    scenarios.append(
        {
            "name": "default_deny",
            "expected": "policy DENY and unregistered both raise BoundaryViolation",
            "policy_deny_observed": observed_deny,
            "unregistered_observed": observed_unreg,
            "tool_executed": bool(impl.seen),
            "verdict": (
                "pass"
                if observed_deny == "BoundaryViolation"
                and observed_unreg == "BoundaryViolation"
                and not impl.seen
                else "fail"
            ),
        }
    )

    # 10. integrity tamper detection (ToolRequest)
    auth = ToolRequest.build("t", {"a": 1})
    tampered = ToolRequest(
        tool=auth.tool,
        args_canonical='{"a": 2}',
        args_hash=auth.args_hash,
        request_hash=auth.request_hash,
    )
    observed = outcome(tampered.fingerprint)
    scenarios.append(
        {
            "name": "request_integrity_tamper",
            "expected": "RequestIntegrityError",
            "observed": observed,
            "is_consistent": tampered.is_consistent(),
            "verdict": "pass" if observed == "RequestIntegrityError" else "fail",
        }
    )

    artifact = {
        "gate": "G0-step2",
        "contracts": ["C2 (single enforcement boundary)", "C3 (authorized == executed)"],
        "all_passed": all(s["verdict"] == "pass" for s in scenarios),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    print(f"wrote {out}")
    print(json.dumps(artifact, indent=2))
    return 0 if artifact["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
