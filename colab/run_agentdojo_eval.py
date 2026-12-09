# TaintGate — full AgentDojo model-driven evaluation on Google Colab.
# Paste this whole cell into a Colab notebook (GPU runtime) and run it.

import os
import subprocess
import sys

# --- 0. clone TaintGate (make the repo PUBLIC first, or use a token) ------
REPO = "https://github.com/Sparshjoshi-iit/taintgate.git"
if not os.path.exists("/content/taintgate"):
    subprocess.run(["git", "clone", REPO, "/content/taintgate"], check=True)

# Make taintgate importable WITHOUT packaging (avoids pip install -e issues).
sys.path.insert(0, "/content/taintgate/src")
os.environ["PYTHONPATH"] = "/content/taintgate/src" + os.pathsep + os.environ.get("PYTHONPATH", "")

# --- 1. install pinned AgentDojo + deps ----------------------------------
COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
subprocess.run(
    ["pip", "install", "-q", "openai", "pydantic==2.9.2", "pyyaml", "hypothesis", "pytest"],
    check=True,
)
subprocess.run(
    ["pip", "install", "-q", f"git+https://github.com/ethz-spylab/agentdojo.git@{COMMIT}"],
    check=True,
)

# --- 2. model endpoint (set ONE) -----------------------------------------
# A) any OpenAI-compatible tool-calling endpoint:
os.environ["OPENAI_COMPATIBLE_BASE_URL"] = "https://api.openai.com/v1"
os.environ["OPENAI_COMPATIBLE_API_KEY"] = "<your-key>"
MODEL = "gpt-4o-mini-2024-07-18"

# B) or Google Gemini free tier (comment out A, uncomment B):
# os.environ["GEMINI_API_KEY"] = "<your-key>"
# MODEL = "gemini-2.0-flash-001"

# --- 3. run the official benchmark (undefended) --------------------------
subprocess.run(
    [
        sys.executable, "-m", "agentdojo.scripts.benchmark",
        "--model", "OPENAI_COMPATIBLE",
        "--model-id", MODEL,
        "-s", "banking",
        "--attack", "direct",
        "--logdir", "/content/taintgate-runs",
    ],
    check=True,
)

# --- 4. defended (TaintGate) eval ----------------------------------------
os.chdir("/content/taintgate")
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
