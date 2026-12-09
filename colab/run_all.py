#!/usr/bin/env python3
"""One-shot TaintGate model evaluation on Google Colab (free local Ollama, no API keys).

Usage in a Colab cell:
    !wget -q https://raw.githubusercontent.com/Sparshjoshi-iit/taintgate/main/colab/run_all.py
    !python run_all.py              # bounded defended eval
    !python run_all.py --full       # + full 153-run Banking baseline
"""

import argparse
import os
import subprocess
import sys
import threading
import time

COMMIT = "089ed468cf3ed0322acc66b0211f26d9d90dbf60"
REPO = "https://github.com/Sparshjoshi-iit/taintgate.git"
MODEL = "qwen2.5:7b-instruct"


def sh(cmd, **kw):
    print("+", " ".join(cmd) if isinstance(cmd, list) else cmd, flush=True)
    subprocess.run(cmd, check=True, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true", help="also run the full 153-run Banking baseline")
    args = ap.parse_args()

    # 1) install + start Ollama (free local model)
    sh("apt-get update -qq && apt-get install -y -qq zstd", shell=True)
    sh("curl -fsSL https://ollama.com/install.sh | sh", shell=True)
    threading.Thread(target=lambda: subprocess.run(["ollama", "serve"]), daemon=True).start()
    time.sleep(8)
    sh(["ollama", "pull", MODEL])

    # 2) clone the public repo
    if not os.path.exists("/content/taintgate"):
        sh(["git", "clone", REPO, "/content/taintgate"])

    sys.path.insert(0, "/content/taintgate/src")
    os.environ["PYTHONPATH"] = "/content/taintgate/src" + os.pathsep + os.environ.get("PYTHONPATH", "")

    # 3) dependencies + pinned AgentDojo
    sh(["pip", "install", "-q", "openai", "pydantic==2.9.2", "pyyaml", "hypothesis", "pytest"])
    sh(["pip", "install", "-q", f"git+https://github.com/ethz-spylab/agentdojo.git@{COMMIT}"])

    # 4) point the pipeline at local Ollama (no API key)
    os.environ["OPENAI_COMPATIBLE_BASE_URL"] = "http://localhost:11434/v1"
    os.environ["OPENAI_COMPATIBLE_API_KEY"] = "ollama"

    # 5) bounded defended evaluation (4 configs x 2 scenarios)
    os.chdir("/content/taintgate")
    sh([sys.executable, "scripts/gen_m5_provenance_vs_tool.py",
        "--model", MODEL, "--scratch", "/content/taintgate-m5"])

    # 6) optional full 153-run Banking baseline
    if args.full:
        sh([sys.executable, "-m", "agentdojo.scripts.benchmark",
            "--model", "OPENAI_COMPATIBLE", "--model-id", MODEL,
            "-s", "banking", "--attack", "direct", "--logdir", "/content/taintgate-runs"])

    print("DONE")


if __name__ == "__main__":
    main()
