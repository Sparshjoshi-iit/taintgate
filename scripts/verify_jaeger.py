import json
import sys
import time
import urllib.request

sys.path.insert(0, "src")

from taintgate.enforcement import Gateway, Tool
from taintgate.policy import Authorization, Decision
from taintgate.observability import init_tracer, record_decision

ALLOW_ALL = """
schema: taintgate.policy/v1
policy_id: allow-all
version: "1"
rules:
  - {id: allow, tool: "*", decision: ALLOW}
"""


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "ok")


def main():
    tracer = init_tracer(endpoint="http://localhost:4318/v1/traces")
    gw = Gateway(authorizer=AllowAll(), observer=lambda r: record_decision(tracer, r))
    gw.register(Tool("lookup", lambda a: {"ok": True}))
    gw.authorize_and_execute("lookup", {"id": 1})
    print("span emitted for decision; waiting for Jaeger ingest...")
    time.sleep(3)

    # Query Jaeger for the service's traces.
    for _ in range(5):
        try:
            with urllib.request.urlopen(
                "http://localhost:16686/api/traces?service=taintgate&limit=10", timeout=5
            ) as resp:
                data = json.loads(resp.read().decode())
            if data.get("data"):
                traces = data["data"]
                n_spans = sum(len(t.get("spans", [])) for t in traces)
                print(f"Jaeger reports {len(traces)} trace(s), {n_spans} span(s)")
                for t in traces:
                    for s in t.get("spans", []):
                        print("  span:", s.get("operationName"), [k.value for k in (s.get("tags") or []) if k.get("key") in ("tool", "decision")])
                return
        except Exception as exc:
            time.sleep(2)
    print("No traces found in Jaeger yet.")


if __name__ == "__main__":
    main()
