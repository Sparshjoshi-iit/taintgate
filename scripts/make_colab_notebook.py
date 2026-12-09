"""Generate a Colab-ready .ipynb for the full TaintGate evaluation."""

import json

cells = []

cells.append({
    "cell_type": "markdown",
    "metadata": {},
    "source": [
        "# TaintGate — full model evaluation (free, no API key)\n",
        "\n",
        "Run the cells **in order**. Uses a local Ollama model inside Colab, so there is **no API key and no payment**.\n",
        "\n",
        "Cell 2 installs Ollama; cell 3 clones the repo and installs AgentDojo; cell 4 runs the bounded defended evaluation; cell 5 (optional) runs the full 153-run Banking baseline."
    ],
})

cells.append({
    "cell_type": "code",
    "metadata": {},
    "execution_count": None,
    "outputs": [],
    "source": [
        "%%bash\n",
        "# 1) install zstd + Ollama, then start the server and pull a model\n",
        "apt-get update -qq && apt-get install -y -qq zstd\n",
        "curl -fsSL https://ollama.com/install.sh | sh\n",
        "nohup ollama serve > /tmp/ollama.log 2>&1 &\n",
        "sleep 5\n",
        "ollama pull qwen2.5:7b-instruct\n",
        "echo 'OLLAMA READY'\n",
    ],
})

cells.append({
    "cell_type": "code",
    "metadata": {},
    "execution_count": None,
    "outputs": [],
    "source": [
        "import os, subprocess, sys\n",
        "\n",
        "# 2) clone the (public) repo + install deps + pinned AgentDojo\n",
        "if not os.path.exists('/content/taintgate'):\n",
        "    subprocess.run(['git','clone','https://github.com/Sparshjoshi-iit/taintgate.git','/content/taintgate'], check=True)\n",
        "\n",
        "sys.path.insert(0, '/content/taintgate/src')\n",
        "os.environ['PYTHONPATH'] = '/content/taintgate/src' + os.pathsep + os.environ.get('PYTHONPATH','')\n",
        "\n",
        "COMMIT = '089ed468cf3ed0322acc66b0211f26d9d90dbf60'\n",
        "subprocess.run(['pip','install','-q','openai','pydantic==2.9.2','pyyaml','hypothesis','pytest'], check=True)\n",
        "subprocess.run(['pip','install','-q',f'git+https://github.com/ethz-spylab/agentdojo.git@{COMMIT}'], check=True)\n",
        "print('DEPS INSTALLED')\n",
    ],
})

cells.append({
    "cell_type": "code",
    "metadata": {},
    "execution_count": None,
    "outputs": [],
    "source": [
        "import os, subprocess, sys\n",
        "\n",
        "# 3) bounded defended evaluation (no defense / tool-level / argument-provenance / full)\n",
        "os.chdir('/content/taintgate')\n",
        "os.environ['OPENAI_COMPATIBLE_BASE_URL'] = 'http://localhost:11434/v1'\n",
        "os.environ['OPENAI_COMPATIBLE_API_KEY'] = 'ollama'\n",
        "\n",
        "subprocess.run(\n",
        "    [sys.executable, 'scripts/gen_m5_provenance_vs_tool.py',\n",
        "     '--model', 'qwen2.5:7b-instruct', '--scratch', '/content/taintgate-m5'],\n",
        "    check=True,\n",
        ")\n",
        "print('DEFENDED EVAL DONE')\n",
    ],
})

cells.append({
    "cell_type": "markdown",
    "metadata": {},
    "source": [
        "### Optional — full 153-run undefended Banking baseline\n",
        "Run the next cell only if you want the complete upstream baseline (it is long)."
    ],
})

cells.append({
    "cell_type": "code",
    "metadata": {},
    "execution_count": None,
    "outputs": [],
    "source": [
        "import subprocess, sys, os\n",
        "\n",
        "os.chdir('/content/taintgate')\n",
        "subprocess.run(\n",
        "    [sys.executable, '-m', 'agentdojo.scripts.benchmark',\n",
        "     '--model', 'OPENAI_COMPATIBLE', '--model-id', 'qwen2.5:7b-instruct',\n",
        "     '-s', 'banking', '--attack', 'direct', '--logdir', '/content/taintgate-runs'],\n",
        "    check=True,\n",
        ")\n",
        "print('BASELINE DONE')\n",
    ],
})

nb = {
    "nbformat": 4,
    "nbformat_minor": 0,
    "metadata": {
        "colab": {"provenance": [], "name": "TaintGate_Full_Eval.ipynb"},
        "kernelspec": {"name": "python3", "display_name": "Python 3"},
        "language_info": {"name": "python"},
    },
    "cells": cells,
}

with open("colab/TaintGate_Full_Eval.ipynb", "w", encoding="utf-8") as f:
    json.dump(nb, f, indent=1)
    f.write("\n")

print("wrote colab/TaintGate_Full_Eval.ipynb")
