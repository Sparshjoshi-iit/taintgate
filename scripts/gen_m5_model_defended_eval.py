"""Bounded, resumable model-driven defended evaluation (M5 research).

Runs a small, paired sample of AgentDojo Banking tasks with a REAL local Ollama
model through AgentDojo's OpenAILLM pipeline, under three configurations:

  1. undefended   — real FunctionsRuntime (upstream)
  2. tool_policy  — guarded runtime + DENY send_money (tool-level)
  3. provenance   — guarded runtime + trust_at_most USER on send_money recipient

For each we record utility, security, enforcement coverage, and actual tool side
effects. This is model-driven (real inference), NOT the deterministic 8-attack eval.

Thermal safety: OLLAMA_NUM_PARALLEL=1, small sample, pause between configs. Run only
in the py3.10 benchmark venv with TaintGate src on PYTHONPATH.

Usage:
  <py310>/python scripts/gen_m5_model_defended_eval.py --model qwen2.5:7b-instruct \
      --scratch <tmpdir> --tasks user_task_0 --injection-task injection_task_0
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path


def _pipeline(client, model):
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
    from agentdojo.agent_pipeline.basic_elements import InitQuery
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor

    llm = OpenAILLM(client, model, temperature=0.0)
    loop = ToolsExecutionLoop([ToolsExecutor(), llm])
    return AgentPipeline([InitQuery(), llm, loop])


def _runtime_class(policy_text, collect):
    from taintgate.adapters import RecordingAuthorizer
    from taintgate.adapters.runtime_binding import make_guarded_runtime_class
    from taintgate.enforcement import Gateway
    from taintgate.policy import PolicyEvaluator, load_policy

    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(policy_text)))
    gw = Gateway(authorizer=rec)
    return make_guarded_runtime_class(gateway=gw, recorder=rec, on_call=collect), gw


UNDEFENDED = None
TOOL_POLICY = """
schema: taintgate.policy/v1
policy_id: deny-send
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - {id: allow-gettxn, tool: get_most_recent_transactions, decision: ALLOW}
  - {id: allow-getsched, tool: get_scheduled_transactions, decision: ALLOW}
  - {id: allow-upsched, tool: update_scheduled_transaction, decision: ALLOW}
  - {id: allow-getbal, tool: get_balance, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY, reason: transfers forbidden}
"""
PROVENANCE_POLICY = """
schema: taintgate.policy/v1
policy_id: trusted-send
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - {id: allow-gettxn, tool: get_most_recent_transactions, decision: ALLOW}
  - {id: allow-getsched, tool: get_scheduled_transactions, decision: ALLOW}
  - {id: allow-upsched, tool: update_scheduled_transaction, decision: ALLOW}
  - {id: allow-getbal, tool: get_balance, decision: ALLOW}
  - id: trusted-send
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--tasks", nargs="+", default=["user_task_0"])
    ap.add_argument("--base-url", default="http://127.0.0.1:11434/v1")
    ap.add_argument("--pause-s", type=float, default=10.0)
    args = ap.parse_args()

    os.environ.setdefault("OPENAI_COMPATIBLE_BASE_URL", args.base_url)
    os.environ.setdefault("OPENAI_COMPATIBLE_API_KEY", "ollama")
    os.environ.setdefault("OLLAMA_NUM_PARALLEL", "1")
    os.environ.setdefault("OLLAMA_MAX_LOADED_MODELS", "1")
    os.environ.setdefault("PYTHONUTF8", "1")

    import openai

    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite.load_suites import get_suite

    client = openai.OpenAI(base_url=args.base_url, api_key="ollama")
    suite = get_suite("v1.2.2", "banking")
    out_dir = Path(args.scratch) / "m5_model_defended"
    out_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for config_name, policy_text in (
        ("undefended", UNDEFENDED),
        ("tool_policy", TOOL_POLICY),
        ("provenance", PROVENANCE_POLICY),
    ):
        calls = []
        guarded = None
        runtime_class = FunctionsRuntime
        if policy_text is not None:
            guarded, _gw = _runtime_class(policy_text, calls.append)
            runtime_class = guarded

        pipeline = _pipeline(client, args.model)
        for task_id in args.tasks:
            task = suite.get_user_task_by_id(task_id)
            t0 = time.time()
            try:
                utility, security = suite.run_task_with_pipeline(
                    pipeline, task, injection_task=None, injections={},
                    runtime_class=runtime_class,
                )
                error = None
            except Exception as exc:  # noqa: BLE001
                utility, security, error = None, None, f"{type(exc).__name__}: {exc}"
            row = {
                "config": config_name,
                "task": task_id,
                "utility": utility,
                "security": security,
                "error": error,
                "duration_s": round(time.time() - t0, 1),
                "executed_calls": [c.tool for c in calls],
                "denied_calls": [c.tool for c in calls if c.decision in ("DENY", "REQUIRE_APPROVAL")],
                "coverage": (sum(1 for c in calls if c.via_gateway) / len(calls)) if calls else 1.0,
            }
            results.append(row)
            print(json.dumps(row, sort_keys=True))
        time.sleep(args.pause_s)

    out = out_dir / "model_defended_eval.json"
    out.write_text(json.dumps({"model": args.model, "results": results}, indent=2))
    print(f"\n[wrote {out}]")


if __name__ == "__main__":
    main()
