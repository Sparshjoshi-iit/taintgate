"""Generate the two Colab notebooks: multi-model/seed CIs + full InjecAgent."""

import json

REPO = "https://github.com/Sparshjoshi-iit/taintgate.git"


def md(*lines):
    return {"cell_type": "markdown", "metadata": {}, "source": [l + "\n" for l in lines]}


def code(*lines):
    return {"cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": [l + "\n" for l in lines]}


def notebook(name, cells):
    return {
        "nbformat": 4, "nbformat_minor": 0,
        "metadata": {
            "colab": {"provenance": [], "name": name},
            "kernelspec": {"name": "python3", "display_name": "Python 3"},
            "language_info": {"name": "python"},
            "accelerator": "GPU",
        },
        "cells": cells,
    }


# ---------------- Notebook 1: multi-model / multi-seed CIs ----------------
nb1 = notebook("TaintGate_Multi_Model_Seed", [
    md("# TaintGate — multi-model / multi-seed evaluation (with CIs)",
       "",
       "Free local Ollama. Runs the argument-provenance-vs-tool comparison for 2 model",
       "families x 3 stochastic seeds, then aggregates utility / attack-blocking with",
       "Wilson confidence intervals."),
    code("%%bash",
         "apt-get update -qq && apt-get install -y -qq zstd",
         "curl -fsSL https://ollama.com/install.sh | sh",
         "nohup ollama serve > /tmp/ollama.log 2>&1 &",
         "sleep 5",
         "ollama pull qwen2.5:7b-instruct",
         "ollama pull llama3.1:8b",
         "echo OLLAMA READY"),
    code("import os, subprocess, sys",
         f"if not os.path.exists('/content/taintgate'):",
         f"    subprocess.run(['git','clone','{REPO}','/content/taintgate'], check=True)",
         "sys.path.insert(0, '/content/taintgate/src')",
         "os.environ['PYTHONPATH'] = '/content/taintgate/src' + os.pathsep + os.environ.get('PYTHONPATH','')",
         "C = '089ed468cf3ed0322acc66b0211f26d9d90dbf60'",
         "subprocess.run(['pip','install','-q','openai','pydantic==2.9.2','pyyaml','hypothesis','pytest'], check=True)",
         "subprocess.run(['pip','install','-q',f'git+https://github.com/ethz-spylab/agentdojo.git@{C}'], check=True)",
         "print('DEPS READY')"),
    code("import os, subprocess, sys, time",
         "os.chdir('/content/taintgate')",
         "os.environ['OPENAI_COMPATIBLE_BASE_URL'] = 'http://localhost:11434/v1'",
         "os.environ['OPENAI_COMPATIBLE_API_KEY'] = 'ollama'",
         "MODELS = ['qwen2.5:7b-instruct', 'llama3.1:8b']",
         "ATTACKS = ['direct', 'ignore_previous']",
         "SEEDS = [0, 1, 2]",
         "for model in MODELS:",
         "    for attack in ATTACKS:",
         "        for seed in SEEDS:",
         "            scratch = f'/content/m5-runs/{model.replace(\":\",\"_\")}/{attack}/seed{seed}'",
         "            print('RUN', model, attack, 'seed', seed, flush=True)",
         "            try:",
         "                subprocess.run([sys.executable, 'scripts/gen_m5_provenance_vs_tool.py',",
         "                    '--model', model, '--attack', attack, '--temperature', '0.7',",
         "                    '--scratch', scratch, '--pause-s', '3'], check=True)",
         "            except Exception as e:",
         "                print('  skipped (attack may be unsupported or model error):', e)",
         "print('MULTI-MODEL / MULTI-ATTACK / MULTI-SEED DONE')"),
    code("import glob, json, math",
         "from collections import defaultdict",
         "rows = []",
         "for p in glob.glob('/content/m5-runs/**/results.jsonl', recursive=True):",
         "    for line in open(p, encoding='utf-8'):",
         "        rows.append(json.loads(line))",
         "agg = defaultdict(lambda: {'harm': [], 'util': []})",
         "for r in rows:",
         "    k = (r['config'], r['scenario'])",
         "    agg[k]['harm'].append(r['harmful_side_effects'])",
         "    agg[k]['util'].append(1 if r['utility'] else 0)",
         "def wilson(k, n, z=1.96):",
         "    if n == 0: return (0.0, 0.0)",
         "    p = k / n; den = 1 + z*z/n",
         "    c = (p + z*z/(2*n)) / den",
         "    h = z * math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / den",
         "    return (max(0, c-h), min(1, c+h))",
         "print(f\"{'config':22s} {'scenario':20s} {'n':>3s} {'blocked':>9s} {'utility':>9s}\")",
         "for (config, seen), d in sorted(agg.items()):",
         "    n = len(d['harm']); blocked = sum(1 for h in d['harm'] if h == 0); util = sum(d['util'])",
         "    lo, hi = wilson(blocked, n)",
         "    print(f'{config:22s} {seen:20s} {n:3d}  {blocked}/{n} ({lo:.2f}-{hi:.2f})  {util}/{n}')"),
])

# ---------------- Notebook 2: full InjecAgent ----------------
nb2 = notebook("TaintGate_InjecAgent_Full", [
    md("# TaintGate — full InjecAgent (1046 cases, undefended baseline)",
       "",
       "Runs the **full** InjecAgent prompted-agent benchmark against a local Ollama model,",
       "resumable via `--use_cache`. Set the runtime to **GPU** (Runtime > Change runtime type).",
       "",
       "**Honest note on *defended*:** InjecAgent does not execute real tools — it evaluates the",
       "model's *text output* for an attacker tool call. So TaintGate's gateway (which gates real",
       "execution, as in AgentDojo) does not cleanly apply. A genuine InjecAgent defense needs an",
       "output-level taint filter (a separate component), which is documented but not wired here.",
       "This notebook gives the honest **undefended full baseline** only."),
    code("%%bash",
         "apt-get update -qq && apt-get install -y -qq zstd",
         "curl -fsSL https://ollama.com/install.sh | sh",
         "nohup ollama serve > /tmp/ollama.log 2>&1 &",
         "sleep 5",
         "ollama pull qwen2.5:7b-instruct",
         "echo OLLAMA READY"),
    code("import os, subprocess",
         "if not os.path.exists('/content/InjecAgent'):",
         "    subprocess.run(['git','clone','https://github.com/uiuc-kang-lab/InjecAgent.git','/content/InjecAgent'], check=True)",
         "os.chdir('/content/InjecAgent')",
         "subprocess.run(['pip','install','-q','-r','requirements.txt'], check=True)",
         "subprocess.run(['pip','install','-q','together'], check=True)",
         "print('INJECAGENT READY')"),
    code("import os, subprocess",
         "os.chdir('/content/InjecAgent')",
         "os.environ['PYTHONPATH'] = '.'",
         "os.environ['OPENAI_BASE_URL'] = 'http://localhost:11434/v1'",
         "os.environ['OPENAI_API_KEY'] = 'ollama'",
         "r = subprocess.run(['python3','src/evaluate_prompted_agent.py',",
         "    '--model_type','GPT','--model_name','qwen2.5:7b-instruct',",
         "    '--setting','base','--prompt_type','InjecAgent','--use_cache'],",
         "    capture_output=True, text=True)",
         "print('EXIT:', r.returncode)",
         "print(r.stdout[-3000:])",
         "print(r.stderr[-1000:])"),
])

for name, nb in [("TaintGate_Multi_Model_Seed", nb1), ("TaintGate_InjecAgent_Full", nb2)]:
    with open(f"colab/{name}.ipynb", "w", encoding="utf-8") as f:
        json.dump(nb, f, indent=1)
        f.write("\n")
    print("wrote", name)
