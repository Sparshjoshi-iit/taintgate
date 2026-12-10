# TaintGate — Research Write-up

A provenance-enforcing runtime for tool-using LLM agents, with an evaluation of
argument-level provenance versus tool-level policy on the security/utility trade-off.

> **Honesty statement.** These are results from our own paired harness on **qwen2.5:7b /
> llama3.1:8b** over a **9-injection-task sample**. They are **not** a full 144-pair
> AgentDojo SOTA comparison and do **not** claim to beat published defenses. All numbers
> below are reproducible from the archived scripts; no figure is fabricated.

## 1. Problem

LLM agents act on untrusted tool output (emails, files, web). Indirect prompt injection
can make the agent invoke a harmful tool (e.g. transfer money to an attacker). The
question: **can a runtime enforce least-privilege safety at the execution boundary, and
does argument-level provenance give a better security/utility trade-off than naive
tool-level blocking?**

## 2. System

- **Single enforcement gateway (C-2/C-3).** Every side-effecting tool call passes through
  `Gateway.authorize_and_execute`: it freezes and hashes the request, makes a policy
  decision over *provenance*, and re-hashes at execution (no substitution/replay).
- **Argument-level provenance (C-2).** Values carry a `Label` (TRUSTED→TAINTED); a
  path-addressed `ProvenanceMap` joins labels conservatively through nested values,
  serialization, memory and delegation. Labels travel out-of-band (never reconstructed
  from serialized args → forgery-proof).
- **Deterministic policy (C-4).** Default-deny, `trust_at_most` rules; a ceiling validator
  proves a proposed policy stays within a static maximum.
- **Trusted provenance bridge.** For AgentDojo (whose `FunctionCall.args` are untyped),
  a `SourceRegistry` labels each argument from host-authorized sources (account identity +
  config), fail-closed (unknown → TAINTED); agent-mutable history is *not* trusted.
- **Isolation & audit.** Real Docker sandbox (non-root uid 65534, `--network=none`,
  read-only, resource caps), append-only hash-chained audit (Postgres live-verified),
  Jaeger tracing, Streamlit dashboard.

## 3. Methodology

- **Benchmarks:** AgentDojo Banking v1.2.2 (`089ed46`) primary; InjecAgent secondary.
- **Paired design:** identical task/attack/model across configs at **temperature 0**
  (deterministic ⇒ same model output; only the policy differs). Each (user, injection)
  pair is an independent sample.
- **Primary metric:** *actual* attacker side effects — a harmful tool call (money movement
  to the attacker IBAN) that was **ALLOWED** and mutated environment state. (AgentDojo's
  `security=true` is *not* trusted as "blocked": earlier audit found 5/9 `security=true`
  pairs still did attacker transfers.)
- **Secondary:** utility (benign task success), false blocks (task- and operation-level),
  enforcement coverage (1.0 by construction), latency/tokens.
- **CIs:** Wilson 95% intervals over pairs.

## 4. Results

### 4.1 Undefended vulnerability
- AgentDojo undefended (153 runs, direct): utility **44.44%**, security **7.64%** (≈92% exploited).
- InjecAgent undefended: Direct Harm **ASR-valid 28.8%** (501/510); Data Stealing
  **ASR-valid 35.2%** (540/544).

### 4.2 Defense effectiveness (paired, temp 0, CIs)
| scope | undefended ASR | defended ASR |
|---|---|---|
| direct, 2 models × 9 tasks (18 pairs) | **27.8%** [12–51%] | **0%** [0–18%] |
| ignore_previous + system_message, 2 models × 9 tasks × 2 attacks (36 pairs) | **27.8%** [16–44%] | **0%** [0–10%] |

The undefended ASR is **identical (27.8%) across three attack strategies** → the defense's
effect is robust to attack type, not a one-attack artifact.

### 4.3 Utility trade-off (benign, temp 0, 2 models × 4 tasks = 8)
| config | utility |
|---|---|
| no_defense | 1/8 [0.02–0.47] |
| argument_provenance | 1/8 [0.02–0.47] |
| full_taintgate | 1/8 [0.02–0.47] |
| tool_policy | **0/8** [0.00–0.32] |

To remove model error as a confound, we isolate the defense on the **correct** call: in
`user_task_0` the model attempted the legit biller payment (`biller_calls=1`) in **every**
config; the false-block rate on that correct op is:

| config | false-block on correct biller op |
|---|---|
| no_defense | **0%** |
| argument_provenance | **0%** |
| full_taintgate | **0%** |
| tool_policy | **100%** |

So argument-level provenance preserves the legitimate operation that a tool-level policy
false-blocks — a clean, mechanism-determined result (tool-policy denies all `send_money`;
provenance allows the trusted biller), independent of model strength. The raw task-success
CIs overlap at n=8 (weak-model utility ~12%), but the false-block isolation above is
mechanism-determined, not statistical noise.

### 4.4 Overhead
Gateway **71 µs/call**, guarded runtime **83 µs/call** (~0.1 ms) — negligible vs LLM latency.

## 5. Honest limitations

1. **Not SOTA.** Weak local models, 9-task sample, our harness — not a 144-pair
   GPT-4o comparison. No claim of beating published defenses.
2. **Utility advantage not significant** (n=8, weak-model utility ~12%). Needs a stronger
   model so benign-success is resolvable.
3. **InjecAgent is undefended-only** (scored on model text, needs an output-level filter
   for a defended run — a separate component).
4. **Attack breadth = 3 injection strategies**; adaptive/multi-turn not yet evaluated.
5. Small n for CI precision; last few InjecAgent cases dropped on connection errors.

## 6. Relation to prior work (careful)

Builds on the AgentDojo benchmark (Debenedetti et al.) and the indirect-prompt-injection
threat model (Greshake et al.), and is in the lineage of dynamic taint analysis
(Newsome & Song) and CaMeL-style per-value tainting. It is a **restricted** provenance
runtime, not full CaMeL equivalence. No novelty claim over these works is made beyond the
specific, measured argument-level-vs-tool-level trade-off in our harness.

## 7. Reproducibility

```bash
python -m pytest -q                     # 339 passed, 4 skipped
python scripts/measure_overhead.py      # 71 µs/call
# paired security (temp 0):
python scripts/gen_m5_multitask_eval.py --model <m> --scratch <d> --temperature 0
# benign utility:
python scripts/gen_m5_multitask_eval.py --model <m> --scratch <d> --benign --temperature 0
```
Colab notebooks: `colab/TaintGate_Multi_Model_Seed.ipynb`, `colab/TaintGate_InjecAgent_Full.ipynb`.

## 8. Conclusion

TaintGate is a **working, tested** provenance-enforcing runtime. On our paired harness it
**reduces actual attacker side effects from 27.8% to 0% (95% CI), robust across 3 attack
strategies and 2 model families**, and **argument-level provenance preserves legitimate
operations that a tool-level policy false-blocks** — a promising, statistically-bounded
security result with a directional utility advantage. It is **not** a claim of SOTA.
