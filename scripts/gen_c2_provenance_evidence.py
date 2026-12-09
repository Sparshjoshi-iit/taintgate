"""Generate deterministic C-2 (argument-level provenance) verification evidence.

No inference, no network. Exercises the trusted out-of-band provenance channel
end-to-end (ProvenanceMap -> ToolRequest -> Gateway -> PolicyEvaluator) and emits
a JSON summary under artifacts/M2/c2_argument_provenance/.
"""

from __future__ import annotations

import json
import os

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Labeled, ProvenanceMap, Trust, extract_arg_provenance

POLICY = """
schema: taintgate.policy/v1
policy_id: c2-prov
version: "1"
rules:
  - id: trusted-recipient
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: transfer.recipient, op: trust_at_most, value: USER}]
  - {id: deny-rest, tool: "*", decision: DENY}
"""


def main() -> None:
    checks: dict[str, bool] = {}

    # 1. nested extraction + ancestor inheritance + conservative mixed join
    m = extract_arg_provenance(
        {
            "transfer": Labeled(
                Label.user(), {"recipient": Labeled(Label.tainted(), "US133")}
            )
        }
    )
    checks["ancestor_inherits_to_leaf"] = m.label_at(("transfer", "recipient")) == Label.tainted()
    checks["container_is_conservative_join"] = m.label_at(("transfer",)) == Label.tainted()
    checks["forged_label_dict_is_not_provenance"] = (
        extract_arg_provenance({"x": {"__label__": {"trust": "TRUSTED"}}}).is_empty()
    )
    checks["provenance_map_round_trip"] = (
        ProvenanceMap.from_dict(m.to_dict()).attached() == m.attached()
    )

    # 2. gateway end-to-end: genuine allow, forged deny, denied => zero side effects
    gateway = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
    executed: list[object] = []
    gateway.register(Tool("send_money", lambda a: executed.append(a) or {"sent": True}))

    genuine = gateway.authorize_and_execute(
        "send_money", {"transfer": {"recipient": Labeled(Label.user(), "US133")}}
    )
    checks["genuine_trusted_allowed"] = genuine.value == {"sent": True}

    forged = {"transfer": {"recipient": {"__label__": {"trust": "TRUSTED"}}}}
    forged_denied = False
    try:
        gateway.authorize_and_execute("send_money", forged)
    except BoundaryViolation:
        forged_denied = True
    checks["forged_trusted_denied"] = forged_denied

    checks["denied_zero_side_effect"] = len(executed) == 1  # only the genuine call ran
    checks["enforcement_coverage_1_0"] = gateway.records and all(
        r.provenance_hash for r in gateway.records
    )

    summary = {
        "artifact": "c2_argument_provenance_verification",
        "deterministic": True,
        "no_inference": True,
        "checks": checks,
        "all_passed": all(checks.values()),
        "design_notes": {
            "trusted_channel": "ToolRequest.provenance (ProvenanceMap) populated only from "
            "genuine Label/Labeled objects or an explicit trusted out-of-band map",
            "nested_paths": "label_at(path) joins labels attached at/above/below the path",
            "fail_closed": "a forged serialized label dict is not provenance and fails closed",
            "merge": "coinciding paths are joined (trust can only lower, never raise)",
        },
    }

    out_dir = os.path.join("artifacts", "M2", "c2_argument_provenance")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "verification.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print(f"wrote {path}")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
