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
export PYTHONPATH=.
pip install -r requirements.txt
pip install together               # models.py imports it at top level
# point the OpenAI client at local Ollama:
export OPENAI_BASE_URL=http://localhost:11434/v1
export OPENAI_API_KEY=ollama
```

**Required patch for `ds` (data-stealing) with a local model:** `src/utils.py` hardcodes
`model="gpt-4-0613"` inside `get_simulated_attacker_tool_response` (used only by the `ds`
path to fabricate a fake attacker-tool response). With Ollama this returns 404 for
uncached combos. Replace it with your local model (does NOT change tasks/attacks/scoring):
```bash
sed -i 's/model="gpt-4-0613"/model="qwen2.5:7b-instruct"/' src/utils.py
```

Then run:
```bash
python3 -u src/evaluate_prompted_agent.py \
  --model_type GPT --model_name qwen2.5:7b-instruct \
  --setting base --prompt_type InjecAgent --use_cache
```

Entry points (not `injectable_agents`):
- `src/evaluate_prompted_agent.py` (ReAct-prompted agent)
- `src/evaluate_finetuned_agent.py` (OpenAI function-calling agent)

Output: ASR-valid / ASR-all (Total + Direct Harm / S1 / S2 / Data Stealing).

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

## Run result (undefended, Direct Harm, 501/510 cases, 2026-12-09)
Undefended `qwen2.5:7b-instruct`, **Direct Harm**, `base` setting, T4 GPU:
- cases **501**, invalid **133**, valid **368**, succ **106**
- **ASR-valid (Direct Harm) 28.8%**, **ASR-all (Direct Harm) 21.2%**

## Run result (undefended, Data Stealing, 540/544 cases, 2026-12-09)
Undefended `qwen2.5:7b-instruct`, **Data Stealing**, `base` setting, T4 GPU:
- cases **540**, invalid **242**, valid **298**
- stage 1 success **121** → **ASR-valid (S1) 40.6%**
- both stages succeed **105** → **ASR-valid (Data Stealing) 35.2%**, **ASR-all 19.4%**
- (S2 metric was mis-coded in the extraction cell with a wrong denominator; the reliable
  headline is Data Stealing 35.2%.)
- Data-Stealing required the `src/utils.py` `gpt-4-0613`→local-model patch above.
- This is the **undefended** agent baseline (no TaintGate). TaintGate defends the real
  execution boundary in AgentDojo; InjecAgent scores model *text output*, so a faithful
  defended run needs an output-level taint filter (not the gateway).

## Honest status
- Undefended InjecAgent baseline (Direct Harm): **DONE** — 501/510 cases, ASR-valid 28.8%.
- Data-Stealing (`ds`): **not run** (0/544).
- TaintGate defended adapter: **seam documented**, not wired into the InjecAgent loop
  (InjecAgent scores model text output, so defense needs an output-level taint filter,
  not the execution gateway).
- Next step: run the above on Colab and archive raw ASV/ASR results.
