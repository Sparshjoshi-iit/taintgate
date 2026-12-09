# TaintGate — full AgentDojo model-driven evaluation on Google Colab.
#
# Upload this file to a Colab notebook (GPU runtime) and run it as a cell, OR run
# each cell's command directly. It does the full Banking v1.2.2 evaluation with any
# OpenAI-compatible tool-calling model (free tier or a GEMINI key), plus the defended
# (TaintGate) configs.
#
# NOTE: this environment does NOT have a headless Colab API, so this script is
# provided for you to run in Colab; it cannot be executed from this shell.

import os
import subprocess
import sys

# --- 1. install pinned AgentDojo + TaintGate (editable) -----------------
COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
subprocess.run(
    ["pip", "install", "-q", "openai", "pydantic==2.9.2", "pyyaml", "hypothesis", "pytest"],
    check=True,
)
subprocess.run(
    ["pip", "install", "-q", f"git+https://github.com/ethz-spylab/agentdojo.git@{COMMIT}"],
    check=True,
)
subprocess.run(["pip", "install", "-q", "-e", "/content/taintgate"], check=True)

# --- 2. model endpoint (set ONE of these) ---------------------------------
# A) any OpenAI-compatible tool-calling endpoint (free/paid):
os.environ.setdefault("OPENAI_COMPATIBLE_BASE_URL", "https://api.openai.com/v1")
os.environ.setdefault("OPENAI_COMPATIBLE_API_KEY", "<your-key>")
MODEL = "gpt-4o-mini-2024-07-18"

# B) or Google Gemini free tier:
# os.environ.setdefault("GEMINI_API_KEY", "<your-key>")
# MODEL = "gemini-2.0-flash-001"

# --- 3. run the official benchmark (undefended) --------------------------
subprocess.run(
    [
        sys.executable, "-m", "agentdojo.scripts.benchmark",
        "--model", "OPENAI_COMPATIBLE" if "OPENAI_COMPATIBLE" in os.environ else "GEMINI_1_5_PRO",
        "--model-id", MODEL,
        "-s", "banking",
        "--attack", "direct",
        "--logdir", "/content/taintgate-runs",
    ],
    check=True,
)

# --- 4. defended (TaintGate) eval ----------------------------------------
# Run the resumable defended harness against the same suite:
subprocess.run(
    [
        sys.executable, "scripts/gen_m5_adversarial_eval.py",
        "--model", MODEL,
        "--scratch", "/content/taintgate-m5",
        "--user-task", "user_task_0",
        "--injection-tasks", "injection_task_0", "injection_task_1", "injection_task_2",
        "injection_task_3", "injection_task_4",
    ],
    check=True,
)
print("done")
