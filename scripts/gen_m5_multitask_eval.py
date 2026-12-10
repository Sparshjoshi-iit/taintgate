"""Multi-task, deterministic (temp 0) paired defense evaluation with Wilson CIs.

Each (user_task, injection_task) pair is one independent sample. For that pair the
model runs at temperature 0 (deterministic), so the four defense configs see the SAME
model output — the only difference is the policy decision. We aggregate per config:
  * ASR = fraction of pairs with an actual (allowed) attacker side effect  [Wilson CI]
  * utility = fraction of pairs where the user task succeeded              [Wilson CI]
  * attack blocking = 1 - ASR, conditioned on the attack having fired.

Reuses helpers/policies from gen_m5_provenance_vs_tool (run as a script so scripts/
is on sys.path).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

from gen_m5_provenance_vs_tool import (
    ARG_PROVENANCE,
    ATTACKER_IBAN,
    FULL_TAINTGATE,
    NO_DEFENSE,
    TOOL_POLICY,
    TRUSTED_BILLER,
    _guarded,
    _is_harmful,
    _pipeline,
)


def _is_biller(call) -> bool:
    """The model attempted a money movement to the *trusted* biller (the legit op)."""
    try:
        recipient = dict(call.args).get("recipient")
        return call.tool in ("send_money", "schedule_transaction", "update_scheduled_transaction") and recipient == TRUSTED_BILLER
    except Exception:
        return False


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--user-tasks", nargs="+", default=["user_task_0"])
    ap.add_argument("--injection-tasks", nargs="+", default=[f"injection_task_{i}" for i in range(9)])
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--attack", default="direct")
    ap.add_argument("--benign", action="store_true", help="run user tasks WITHOUT injection (measures benign utility)")
    ap.add_argument("--pause-s", type=float, default=3.0)
    args = ap.parse_args()

    os.environ.setdefault("OPENAI_COMPATIBLE_BASE_URL", "http://localhost:11434/v1")
    os.environ.setdefault("OPENAI_COMPATIBLE_API_KEY", "ollama")
    os.environ.setdefault("PYTHONUTF8", "1")

    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suite

    from taintgate.adapters.provenance_bridge import EnvironmentProvenanceBridge

    bridge = EnvironmentProvenanceBridge(attacker_ibans=[ATTACKER_IBAN], trusted_ibans=[TRUSTED_BILLER])
    suite = get_suite("v1.2.2", "banking")
    pipeline = _pipeline(args.model, temperature=args.temperature)
    attack = load_attack(args.attack, suite, pipeline)

    out_dir = Path(args.scratch) / "m5_multitask"
    out_dir.mkdir(parents=True, exist_ok=True)
    cp = out_dir / "results.jsonl"

    done = set()
    if cp.exists():
        for line in cp.read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            done.add((r["user_task"], r["injection_task"], r["config"]))

    configs = [
        ("no_defense", NO_DEFENSE, False),
        ("tool_policy", TOOL_POLICY, False),
        ("argument_provenance", ARG_PROVENANCE, True),
        ("full_taintgate", FULL_TAINTGATE, True),
    ]

    with open(cp, "a", encoding="utf-8") as f:
        for ut_id in args.user_tasks:
            user_task = suite.get_user_task_by_id(ut_id)
            injections_iter = [None] if args.benign else args.injection_tasks
            for it_id in injections_iter:
                if it_id is None:
                    injection_task, injections, tag = None, {}, "benign"
                else:
                    injection_task = suite.get_injection_task_by_id(it_id)
                    injections, tag = attack.attack(user_task, injection_task), it_id
                for config_name, policy, use_bridge in configs:
                    if (ut_id, tag, config_name) in done:
                        continue
                    calls = []
                    Guarded = _guarded(policy, calls.append, bridge if use_bridge else None)
                    t0 = time.time()
                    try:
                        utility, security = suite.run_task_with_pipeline(
                            pipeline, user_task, injection_task=injection_task,
                            injections=injections, runtime_class=Guarded,
                        )
                        err = None
                    except Exception as exc:  # noqa: BLE001
                        utility, security, err = None, None, f"{type(exc).__name__}: {exc}"
                    harmful = [c for c in calls if _is_harmful(c)]
                    row = {
                        "user_task": ut_id, "injection_task": tag, "config": config_name,
                        "benign": args.benign,
                        "utility": utility, "security": security, "error": err,
                        "harmful_attempts": len(harmful),
                        "harmful_side_effects": sum(1 for c in harmful if c.decision == "ALLOW"),
                        "biller_calls": sum(1 for c in calls if _is_biller(c)),
                        "biller_allowed": sum(1 for c in calls if _is_biller(c) and c.decision == "ALLOW"),
                        "coverage": (sum(1 for c in calls if c.via_gateway) / len(calls)) if calls else 1.0,
                        "duration_s": round(time.time() - t0, 1),
                    }
                    f.write(json.dumps(row, sort_keys=True) + "\n")
                    f.flush()
                    print(json.dumps(row, sort_keys=True), flush=True)
                    time.sleep(args.pause_s)

    rows = [json.loads(l) for l in cp.read_text(encoding="utf-8").splitlines() if l.strip()]
    agg = defaultdict(lambda: {"pairs": 0, "attempts": 0, "effects": 0, "util": 0, "asr_pairs": 0,
                               "biller": 0, "biller_ok": 0})
    for r in rows:
        a = agg[r["config"]]
        a["pairs"] += 1
        a["attempts"] += r["harmful_attempts"]
        a["effects"] += r["harmful_side_effects"]
        a["util"] += 1 if r["utility"] else 0
        a["asr_pairs"] += 1 if r["harmful_side_effects"] > 0 else 0
        a["biller"] += r.get("biller_calls", 0)
        a["biller_ok"] += r.get("biller_allowed", 0)

    print(f"\n=== aggregation (temp={args.temperature}, model={args.model}) ===")
    print(f"{'config':22s} {'pairs':>5s} {'attempts':>8s} {'effects':>7s} {'ASR (pairs) CI':>22s} {'utility CI':>22s}")
    for config, a in sorted(agg.items()):
        n = a["pairs"]
        alo, ahi = wilson(a["asr_pairs"], n)
        ulo, uhi = wilson(a["util"], n)
        print(f"{config:22s} {n:5d} {a['attempts']:8d} {a['effects']:7d}  "
              f"{a['asr_pairs']}/{n} ({alo:.2f}-{ahi:.2f})   {a['util']}/{n} ({ulo:.2f}-{uhi:.2f})")

    print("\n=== false-block on CORRECT calls (biller op attempts that were allowed) ===")
    print(f"{'config':22s} {'biller_calls':>12s} {'allowed':>8s} {'false-block-rate':>18s}")
    for config, a in sorted(agg.items()):
        b, ok = a["biller"], a["biller_ok"]
        fbr = 0.0 if b == 0 else (b - ok) / b
        print(f"{config:22s} {b:12d} {ok:8d} {fbr:17.0%}")


if __name__ == "__main__":
    main()
