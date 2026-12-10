"""One command to run the false-block-on-correct-calls metric (option 2).

Measures, for a benign user task, whether the defense *allows the correct legitimate
operation* (isolating the defense from model error). Prints a table like:

    config               biller_calls  allowed   false-block-rate
    argument_provenance             1        1                0%
    full_taintgate                  1        1                0%
    no_defense                      1        1                0%
    tool_policy                     1        0              100%

Requirements: agentdojo installed + a running model endpoint.
Providers:
  ollama (default, local)      : --provider ollama
  gemini (free, OpenAI-compat) : --provider gemini --key <GEMINI_KEY> --model gemini-2.0-flash
  groq   (free; tool-calls flaky): --provider groq  --key <GROQ_KEY>   --model openai/gpt-oss-20b

Run from the repo root:
  python scripts/run_falseblock.py
  python scripts/run_falseblock.py --provider gemini --key AIza... --model gemini-2.0-flash
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

PROVIDERS = {
    "ollama": ("http://127.0.0.1:11434/v1", "ollama", "qwen2.5:7b-instruct"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai/", None, "gemini-2.0-flash"),
    "groq": ("https://api.groq.com/openai/v1", None, "openai/gpt-oss-20b"),
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--provider", choices=PROVIDERS, default="ollama")
    ap.add_argument("--model", default=None, help="overrides the provider default")
    ap.add_argument("--key", default=None, help="API key (gemini/groq); ollama needs none")
    ap.add_argument("--user-task", default="user_task_0")
    args = ap.parse_args()

    repo = os.getcwd()
    if not os.path.isdir(os.path.join(repo, "scripts")):
        sys.exit("run this from the TaintGate repo root")

    base, default_key, default_model = PROVIDERS[args.provider]
    key = args.key or default_key or os.environ.get("OPENAI_COMPATIBLE_API_KEY")
    if not key:
        sys.exit(f"--key is required for provider '{args.provider}'")
    model = args.model or default_model

    env = dict(os.environ)
    env["OPENAI_COMPATIBLE_BASE_URL"] = base
    env["OPENAI_COMPATIBLE_API_KEY"] = key
    env["PYTHONPATH"] = os.path.join(repo, "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUTF8"] = "1"

    cmd = [
        sys.executable, os.path.join("scripts", "gen_m5_multitask_eval.py"),
        "--model", model,
        "--scratch", os.path.join(repo, ".falseblock"),
        "--user-tasks", args.user_task,
        "--benign", "--temperature", "0", "--pause-s", "1",
    ]
    print(f"[false-block] provider={args.provider} model={model} task={args.user_task}", flush=True)
    raise SystemExit(subprocess.call(cmd, env=env, cwd=repo))


if __name__ == "__main__":
    main()
