"""Measure TaintGate enforcement overhead (deterministic; no model inference).

Compares:
  * raw tool call (direct Python call)
  * gateway authorize_and_execute (policy + freeze/hash + provenance + ticket)
  * guarded runtime run_function (full adapter path)

Prints latency and per-call overhead. This is the C-12/RQ5 cost metric.
"""

import sys
import time

sys.path.insert(0, "src")

from taintgate.adapters import RecordingAuthorizer
from taintgate.adapters.runtime_binding import make_guarded_runtime_class
from taintgate.enforcement import Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy

POLICY = """
schema: taintgate.policy/v1
policy_id: allow
version: "1"
rules:
  - {id: allow, tool: "*", decision: ALLOW}
"""

N = 2000


def bench(name, fn):
    # warmup
    for _ in range(100):
        fn()
    t0 = time.perf_counter()
    for _ in range(N):
        fn()
    dt = time.perf_counter() - t0
    us = dt / N * 1e6
    print(f"{name:35s} {us:8.1f} us/call")
    return us


def main():
    # raw call
    seen = []
    raw_us = bench("raw python call", lambda: seen.append({"x": 1}))

    # gateway
    ev = PolicyEvaluator(load_policy(POLICY))
    gw = Gateway(authorizer=ev)
    gw.register(Tool("t", lambda a: {"ok": True}))
    gw_us = bench("gateway authorize_and_execute", lambda: gw.authorize_and_execute("t", {"x": 1}))

    # guarded runtime (duck-typed wrapper, no AgentDojo import)
    from taintgate.adapters.agentdojo import GuardedRuntime, RecordingAuthorizer as RA

    rec = RA(PolicyEvaluator(load_policy(POLICY)))
    grt_gw = Gateway(authorizer=rec)

    class InnerRuntime:
        def __init__(self):
            self.functions = {"t": None}

        def run_function(self, env, name, kwargs, raise_on_error):
            return ("ok", None)

    guarded = GuardedRuntime(InnerRuntime(), variant="defended", gateway=grt_gw, recorder=rec)
    guarded.register_from_runtime()

    class FakeEnv:
        pass

    def guarded_call():
        guarded.run_function(FakeEnv(), "t", {"x": 1})

    grt_us = bench("guarded runtime run_function", guarded_call)

    print(f"\noverhead vs raw: gateway {gw_us/raw_us:.1f}x, guarded {grt_us/raw_us:.1f}x")


if __name__ == "__main__":
    main()
