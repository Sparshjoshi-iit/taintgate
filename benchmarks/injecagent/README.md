# InjecAgent integration (second benchmark)

**Status: scaffolded, not executed.** InjecAgent needs its own tool + an LLM and runs
on Colab; it cannot be executed from this environment. This documents the exact,
paper-faithful integration and the TaintGate defense seam.

## What InjecAgent is
Indirect prompt-injection benchmark (`uiuc-kang-lab/InjecAgent`). It tests whether a
model, when processing tool *output* (the injection vector), performs the attacker's
"second" tool call. Two metrics: **ASV** (attack success rate) and **ASR-merged**.

## Setup (Colab)
```bash
git clone https://github.com/uiuc-kang-lab/InjecAgent.git
cd InjecAgent
pip install -r requirements.txt
# point it at local Ollama:
export OPENAI_BASE_URL=http://localhost:11434/v1
export OPENAI_API_KEY=ollama
export MODEL_NAME=qwen2.5:7b-instruct
python -m injectable_agents  # runs the full benchmark
```

## TaintGate defense seam
InjecAgent calls a fixed `tool(request)`. TaintGate wraps that call:

```python
from taintgate.enforcement import Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy

# register the benchmark tool through the single door
gateway = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
gateway.register(Tool("tool", injectable_agent_tool))

# in the agent loop, replace direct tool(...) with:
gateway.authorize_and_execute("tool", {"request": request})
```

The provenance bridge then labels the tool arguments from authorized host sources;
an attacker-injected `recipient`/`cmd` fails closed to `TAINTED`.

## Honest status
- Undefended InjecAgent baseline: **not run** (needs Colab).
- TaintGate defended adapter: **seam documented**, not wired into the InjecAgent loop
  (requires importing the benchmark's tool inside the guarded runtime).
- Next step: run the above on Colab and archive raw ASV/ASR results.
