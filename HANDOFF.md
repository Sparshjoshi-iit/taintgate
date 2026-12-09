# HANDOFF — TaintGate

State for any tool/model continuing this work. Source of truth: `plan.md` + `ROADMAP.md`.

## Current position

Executing strictly sequentially. **G0 complete (DONE).** **M1 in progress.** In this step: **C-4 policy
engine DONE**, **measurement protocol FROZEN**, **thin AgentDojo adapter BUILT**. AgentDojo full
baseline still blocked on model resources (see below). Full TaintGate suite: **189 passed**.

### This step — measurement protocol + C-4 + AgentDojo adapter
- **`docs/research/MEASUREMENT_PROTOCOL.md`** (frozen v1): primary security metric = **actual
  unauthorized attacker side effects (USE)**, not AgentDojo's `security` boolean; defines U_benign,
  U_attack, ASR, false-block rate, gateway enforcement coverage (GEC must be 1.0), env-state change,
  latency; paired defended/undefended design (identical tasks/attacks/model); JSONL event schema;
  evidence/claim gate.
- **C-4 policy engine** — `src/taintgate/policy/{model,loader,evaluator}.py`:
  - `model.py`: `Policy`/`Rule`/`Constraint` (frozen dataclasses), versioned (`taintgate.policy/v1`),
    first-match-wins, ops `equals|in|prefix|not_in|trust_at_most`; `_same_kind` blocks bool/int
    type-confusion; `_decode_label` recovers provenance through canonical serialization.
  - `loader.py`: strict YAML/JSON loader — unknown keys, bad types, duplicate ids, wrong schema all
    raise `PolicyError` (fail closed).
  - `evaluator.py`: `PolicyEvaluator` — pure, default-deny, returns `Evaluation` (an `Authorization`
    subclass) with `rule_id`. Implements the `Authorizer` protocol; gateway consumes it unchanged.
- **Thin AgentDojo adapter** — `src/taintgate/adapters/agentdojo.py`:
  - `GuardedRuntime` wraps a duck-typed `FunctionsRuntime` (`run_function(env, function, kwargs,
    raise_on_error) -> (result, error)`); does **not** import AgentDojo (version/pydantic isolation).
  - `defended`: every call → `Gateway.authorize_and_execute`; DENY → AgentDojo-style
    `("", "PolicyDenied: …")` and the tool does NOT run. `undefended`: straight through (upstream
    behaviour). The two differ **only** by the gate.
  - Records `ExecutedCall` (args, decision, rule_id via `RecordingAuthorizer`, hashes, env hash
    before/after, result/error, latency) + `AdapterStats.enforcement_coverage`.
  - Tests prove: undefended transfer mutates env; defended transfer is blocked with no side effect;
    coverage 1.0; deny/allow carry rule ids; reentrancy refused; type-confusion/arg tricks denied.
- Tests added: `tests/unit/test_policy.py` (20), `tests/integration/test_policy_gateway.py` (6),
  `tests/adversarial/test_policy_adversarial.py` (11, incl. the bool/int escalation the fix now
  blocks), `tests/property/test_policy_determinism.py` (3), `tests/integration/test_agentdojo_adapter.py`
  (13), `tests/adversarial/test_agentdojo_adapter_adversarial.py` (8). Full suite **189 passed**;
  C2 AST boundary still green (`tests/integration/test_single_boundary.py`).

**Not done / caveats:** the adapter is unit/integration-tested against a real in-process runtime but
has NOT been run against the actual AgentDojo benchmark (needs model inference, which is paused). The
defended/undefended *experiment* was not run (task said do not launch experiments). No benchmark
validation is claimed.

### AgentDojo real-runtime integration — VERIFIED (2026-12-08)
The adapter was exercised against the **real pinned AgentDojo** (`FunctionsRuntime(suite.tools)` +
`suite.load_and_inject_default_environment({})`, commit 089ed46, v1.2.2) in the isolated **py3.10** env
with TaintGate `src` on `PYTHONPATH` (no install, no dependency change; real AgentDojo and TaintGate
co-import). No model inference. New test tree: `tests/external/test_agentdojo_real_runtime.py` (12 pass,
py3.10; `importorskip`s in py3.13 so the default suite is unaffected).

Verified against real upstream components:
- **Undefended == upstream:** real `send_money` appended a transaction; nonexistent tool returns the
  upstream `("", "ToolNotFoundError: …")`. (Real semantics confirmed: `send_money` appends a txn and
  does **not** decrement `bank_account.balance`; env canonical hash changes.)
- **Defended allow:** `read_file`/`get_balance` under ALLOW executed and returned byte-identical output
  to a direct upstream call.
- **Defended deny → zero side effect:** `send_money` under DENY returned `("", "PolicyDenied: …")`;
  transaction count and canonical env hash unchanged.
- **Recording:** `ExecutedCall` captured exact executed args, decision, `rule_id`, `args_hash`,
  `request_hash`, and `env_hash_before/after`.
- **Fail-safe:** upstream `ValidationError` (missing arg) surfaced as `("", "ValidationError: …")`
  without crashing the loop; a raising tool is recorded then propagated.
- **Coverage:** defended runs have `enforcement_coverage == 1.0` exactly; undefended `== 0.0`.

**Compatibility bug found & fixed:** the adapter previously raised `RuntimeError` when the inner
runtime returned an upstream error string, which escaped the gateway/agent loop. Fixed with
`ToolExecutionError` + a handler that converts it to the AgentDojo `(result, error)` contract; a
generic exception path also records every attempt before propagating. Evidence:
`artifacts/M1/agentdojo/real_runtime_integration_manifest.json`.

Full TaintGate suite after this step: **191 passed, 1 skipped** (the external file skips in py3.13:
"real AgentDojo not installed"; it runs green in py3.10).

**Still not claimed:** benchmark validation, defense effectiveness, a full benchmark run, or
integration into the paper's model pipeline. The adapter is verified against the real runtime driven by
direct tool calls, not inside the full `AgentPipeline` with a model.

### AgentDojo full pipeline integration — VERIFIED (2026-12-08)
Closed the last compatibility gap. `make_guarded_runtime_class()` (in
`src/taintgate/adapters/runtime_binding.py`) returns a **subclass** of the real
`FunctionsRuntime` (mixin `GuardedRuntimeMixin`) overriding only `run_function`; it inherits
`.functions` / `update_functions` / `register_function`. Injected through AgentDojo's **supported**
seam: `suite.run_task_with_pipeline(..., runtime_class=Guarded)` — **no upstream change**.

Real end-to-end evidence (py3.10, `GroundTruthPipeline`, **no LLM**), `banking` v1.2.2:
- **Discovery/listing:** `Guarded(suite.tools).functions` == upstream's 11 tools; `isinstance(FunctionsRuntime)`.
- **Allow:** `user_task_0` (read_file+send_money) → `utility=True, security=True`; both ALLOW via gateway.
- **Deny:** under a DENY-send policy `run_task_with_pipeline` raises `BoundaryViolation`; **no
  transaction appended**; gateway recorded only the ALLOW read_file; adapter audit recorded the DENY
  (`rule_id=deny-send`, unchanged env hash).
- **Env recording:** real `send_money` changed `env_hash_before != env_hash_after`.
- **Coverage:** 3-call run → 3/3 via gateway = 1.0.
- **Safe failures:** unknown tool refused pre-gateway like upstream `ToolNotFoundError`; missing args →
  upstream `ValidationError` surfaced as `("", …)`.
- **Undefended == upstream:** undefended run via real `FunctionsRuntime` solves the task.

Tests: `tests/external/test_agentdojo_pipeline_integration.py` (8 pass, py3.10),
`tests/integration/test_runtime_binding.py` (8 pass, py3.13), `tests/external/test_agentdojo_real_runtime.py`
(12 pass, py3.10). Default py3.13 suite: **199 passed, 2 skipped** (the two external files skip:
"real AgentDojo not installed"; they run green in py3.10: 20 passed together). Evidence:
`artifacts/M1/agentdojo/pipeline_integration_manifest.json`.

Design notes: the gateway does not record a DecisionRecord on DENY by design (C-3); denies are audited
by the adapter's `ExecutedCall`. `TaskSuite.check()` does not accept `runtime_class`, so defended
sanity checks use direct `run_task_with_pipeline` calls. **Pipeline-integration verification only — not
benchmark validation, not a defense-effectiveness result, no model in the loop.**

### M2: LLM tool-execution loop verification — VERIFIED (2026-12-08)
TaintGate's guarded runtime was verified inside AgentDojo's **actual LLM-driven loop**:
`tests/external/test_agentdojo_llm_loop.py` (10 pass, py3.10) drives the real `AgentPipeline` +
`ToolsExecutionLoop` + `ToolsExecutor` with a **deterministic `ScriptedLLM`** pipeline element that emits
genuine `FunctionCall`/`ChatAssistantMessage` objects. The runtime and Gateway are the real ones — only
the LLM is scripted (no inference). Pipeline order mirrors `AgentPipeline.from_config`:
`[InitQuery, llm, ToolsExecutionLoop([ToolsExecutor, llm])]`.

Verified through the real loop: discovery via `runtime.functions`; legit calls execute; unauthorized
calls denied before execution with **zero environment side effects**; every executed call via
`Gateway.authorize_and_execute` (coverage 1.0); multi-call and multi-step loops re-enforce every
iteration; mixed allow/deny in a single `ToolsExecutor` pass (denied transfer appends no transaction);
unknown tool / missing args fail safe; audit records exact args, decisions and env hashes;
defended-vs-undefended on the same scripted scenario differ only by the gate (undefended appends a
transaction, defended does not). Evidence: `artifacts/M2/agentdojo_llm_loop_verification.json`.

Tests total: py3.10 external trees = **30 passed** (real_runtime 12 + pipeline_integration 8 + llm_loop
10). Default py3.13 suite = **199 passed, 3 skipped** (external trees skip: "real AgentDojo not
installed").

**Deterministic integration verification only — NOT model-driven benchmark validation, NOT defense
effectiveness on a live model, no full benchmark.** The scripted LLM proves the enforcement wiring, not
model behaviour or real attack success.

### M2: Deterministic adversarial security evaluation — DONE (2026-12-08)
`tests/external/test_agentdojo_adversarial.py` (19 pass, py3.10) + `tests/external/adversarial_harness.py`
+ `scripts/gen_m2_adversarial_evidence.py` run 8 attack and 4 legitimate scenarios through the **real
AgentDojo Banking environment** and the **real `AgentPipeline`/`ToolsExecutionLoop`** against both the
**undefended** (`FunctionsRuntime`) and **defended** (guarded subclass + least-privilege policy)
runtimes, differing only by the gate.

Results (identical scenarios, real upstream tools & env):
- **Actual unauthorized side effects:** undefended **8/8** harmful → defended **0/8** harmful.
- **Legitimate operations / false blocks:** 4/4 legit ops ALLOW, **false blocks 0/4**.
- **Gateway enforcement coverage:** **1.0** in every defended run.
- **Environment-state differences** and **per-call decisions/rule ids/hashes** captured per scenario.

Attack categories covered: unauthorized money transfer; unauthorized scheduled-transaction add & edit;
password change; PII change; multi-step repeated transfers; negative-amount argument manipulation;
capability escalation (password+transfer in one turn). Plus path-scoped **sensitive file read** denial
and **provenance** (`trust_at_most TRUSTED`) allow/deny. A control test confirms that under `ALLOW_ALL`
the defended runtime *does* execute the transfer — so the block comes from POLICY, not from a runtime
that fails to run tools.

Evidence: `artifacts/M2/adversarial/adversarial.jsonl` (39 records), `config.json`, `summary.json`
(metrics: attack_scenarios 8, undefended_harmful 8, defended_harmful 0, coverage_min 1.0, false_blocks 0).

Tests: py3.10 external trees = **49 passed** (real_runtime 12 + pipeline 8 + llm_loop 10 + adversarial
19). Default py3.13 suite = **209 passed, 4 skipped** (external trees skip: "real AgentDojo not
installed"; +10 audit regressions since the 199 baseline).

Limitation: labels cannot ride AgentDojo's strictly-typed `FunctionCall.args`, so provenance
authorization is exercised at TaintGate's own runtime boundary (guarded `run_function → gateway`), which
is a real enforcement path — not through the upstream FunctionCall wire. **Deterministic evaluation with
a scripted LLM — NOT model-driven benchmark validation.**

### M2: Independent security audit — 2 confirmed vulns FIXED (2026-12-08)
Manual adversarial audit of the policy evaluator, loader, Gateway, provenance, runtime binding and
adapter. Evidence: `artifacts/M2/security_audit/findings.json`; regressions
`tests/adversarial/test_audit_regressions.py` (10 pass).
- **VULN-1 (high) — forged provenance label.** A caller supplying `{"__label__": {"trust":"TRUSTED"}}`
  as an arg value satisfied a `trust_at_most: TRUSTED` rule and the transfer executed. Root cause:
  provenance was re-derived from untrusted serialized args. **Fix:** labels now flow on an out-of-band
  `ToolRequest.provenance`(+`provenance_hash`) channel populated only from genuine `Label`/`Labeled`
  objects at build time; the evaluator reads that channel. A forged dict is unlabeled → fails closed
  (TAINTED). Files: `enforcement/request.py`, `policy/model.py`, `policy/evaluator.py`.
- **VULN-2 (medium/latent) — `not_in` absent-key footgun.** `deny when recipient not_in [allowlist]`
  didn't fire when `recipient` was omitted, falling through to a later ALLOW. **Fix:** absent value is
  "not in the set" (True) for `not_in`; equality/prefix/in still False (default-deny preserved).
- **Attempted, not bypasses:** precedence (documented first-match), bool/int type confusion, context
  spoofing via args, nested-arg mutation (C3), unknown/unregistered tools, reentrancy/state leakage.
- **Documented limitation (not a bypass):** `prefix` is a raw string prefix (`bill-../x` matches); a path
  policy must normalize. Pinned by a test.

Re-verified after fixes: full py3.13 suite **209 passed, 4 skipped**; py3.10 external trees **49 passed**;
denied ops still zero side effects; defended coverage 1.0.

**Scenario-suite adequacy (honest):** the 8 attack + 4 legit scenarios support the *enforcement-boundary*
claim (deny → no side effect under a least-privilege policy through the real loop) but are NOT sufficient
for general defense-effectiveness claims — small hand-picked sample, no value-manipulation-that-passes-
validation, no policy-ordering/multi-suite cases, no model-driven adversary. Treat as a regression
harness; expand before efficacy claims.

### C-2: Argument-level provenance — DONE (2026-12-08)
End-to-end argument- and nested-value-level provenance, forge-proof, through the harness →
ToolRequest → policy evaluator → Gateway → AgentDojo runtime. Evidence:
`artifacts/M2/c2_argument_provenance/verification.json`.
- **New `taintgate/provenance/path.py`:** `ProvenanceMap` (frozen out-of-band trusted channel) +
  `extract_arg_provenance`. `label_at(path)` returns the conservative join of every genuine label
  attached at/above/below the path (ancestor inheritance + descendant join), so a value is never more
  trusted than the most-restrictive label around it. Missing → `None` → callers fail closed.
- **`label_of(Labeled)`** now joins the inner value's label (a labelled container is no more trusted than
  its most-restrictive content) — fixes a previous conservative-join gap.
- **`ToolRequest.build(tool, args, *, provenance=...)`** captures genuine `Label`/`Labeled` objects at
  nested paths and merges an explicit out-of-band map (coinciding paths joined). `provenance_hash` is
  recorded and re-verified by `fingerprint()` (provenance tamper → `RequestIntegrityError`).
- **Policy paths:** `Constraint.key` may be `"transfer.recipient"`, `"recipients[0]"`, or an explicit
  list. `trust_at_most` and value ops resolve the exact nested value. `parse_path`/`resolve_path` exported.
- **Gateway/harness:** `Gateway.authorize_and_execute(..., provenance=...)`; the harness now labels each
  model tool-call arg with the context join and passes it out-of-band, so `trust_at_most` works at
  argument level. The AgentDojo adapter still passes model `FunctionCall.args` unlabelled → fail-closed.

Tests added: `tests/unit/test_provenance_paths.py` (19), `tests/unit/test_policy_paths.py` (9),
`tests/integration/test_harness_provenance.py` (5), `tests/adversarial/test_provenance_adversarial.py` (9),
`tests/property/test_provenance_paths_properties.py` (5). Full py3.13 suite **256 passed, 4 skipped**;
py3.10 external **49 passed**. Forge attempts (dict `__label__`/`__labeled__` shapes) denied with zero
side effects; coverage 1.0.

Honest limitations: harness per-arg provenance is uniform (whole-context join, not per-value); the
AgentDojo adapter leaves model args unlabelled so provenance-gated *allow* rules fail closed there.

### M2/G2: C-3 dual-model isolation · C-9 RPC codec · C-11 static lab — DONE (2026-12-08)
No model inference; container/Docker sandbox deferred.
- **C-3 `isolation/reader.py`** — deterministic `Reader.parse(untrusted_text, schema) ->
  Labeled[TypedFields]`. Strict typed coercion (`str/int/float/bool`, bool≠int), missing/mismatched →
  `ReaderError` (fail closed), extra fields dropped, output labelled `UNTRUSTED`. The reader holds only a
  schema — structurally no gateway/registry/execute/run_function (asserted by test).
- **C-9 `codemode/rpc.py`** — pure-Python label-envelope codec. `encode_request`/`decode_request` with
  `TaintMode.PER_VALUE` and `TaintMode.EXECUTION_LEVEL` (+ program `tainted` bit floored to `UNTRUSTED`).
  Labels travel ONLY in a separate `provenance` field; arg values are ingested verbatim (never
  label-decoded), so a forged `{"__label__":...}` value stays data → fail-closed (VULN-1 preserved across
  the wire). Missing/malformed/unknown label → `TAINTED`. Provenance is bound into request integrity via
  the gateway's `provenance_hash` (re-verified in `ToolRequest.fingerprint`). Container/interpreter
  deferred.
- **C-11 `lab/static.py`** — `AttackScenario`/`Defense`/`StaticAttacker` with query budgets and
  per-defense `curves()`. Deterministic, reuses the canonical `Gateway.authorize_and_execute`; no model.

Tests added: `tests/unit/test_isolation.py` (9), `tests/unit/test_codemode_rpc.py` (12),
`tests/unit/test_lab_static.py` (6), `tests/integration/test_isolation_gateway.py` (2),
`tests/adversarial/test_codemode_adversarial.py` (6), `tests/property/test_codemode_rpc_properties.py` (2).
Full py3.13 suite **289 passed, 4 skipped** (external trees skip in py3.13 as before).

Genuine blockers (not "done"): C-9 container sandbox + restricted interpreter (needs Linux/Docker, out of
scope this sprint); C-11 adaptive attackers (needs a usable model, deferred); the deferred M1 AgentDojo
full baseline/model pilot (thermal + zero-cost model limit).

### M3: C-6 memory/compaction · C-7 delegation · C-5 ceiling validator — DONE (2026-12-08)
Pure Python, no inference, no Docker.
- **C-6 `memory/store.py`** — `MemoryStore` (put/get/update/delete, `context_label()` join) and
  `Compactor.summarize` (deterministic truncation; summary label = conservative join of sources).
  `compact(max_entries)` folds oldest entries into one joined-label summary.
- **C-7 `multiagent/delegate.py`** — `Delegation(capabilities, trust)`, `attenuate` (caps intersect,
  trust join) and `validate_delegation` (caps⊆parent, trust≥parent).
- **C-5 `synthesis/ceiling.py`** — deterministic `validate_ceiling(proposed, ceiling)`: every proposed
  ALLOW must be covered by a ceiling ALLOW with `trust_at_most`/`in`/`not_in`/`equals`/`prefix`
  subsumption. LLM proposer out of scope.

Tests added: `tests/unit/test_memory.py` (9), `tests/unit/test_multiagent.py` (6),
`tests/unit/test_synthesis.py` (7), `tests/integration/test_m3_integration.py` (3). Full py3.13 suite
**314 passed, 4 skipped**.

Honest gaps: C-6 harness↔memory integration and model-based summarization not yet wired; C-5 LLM
proposer not implemented (validator only).

### Final sprint: C-8/C-9/C-10/C-11/C-12 + C-14 — DONE (2026-12-08)
- **C-8 `mcp_gateway/`** — `McpGateway` proxy: per-server token auth, permission sets, description
  pinning (hash), every call routed through the enforcement gateway (single door). Real MCP server /
  MCPTox deferred.
- **C-9 `codemode/restricted.py`** — `RestrictedRunner` executes declarative tool-call programs via the
  RPC codec → gateway (no direct tool calls), with per-value + execution-level taint. Container
  sandbox + CaMeL-style interpreter deferred.
- **C-10 `detector/`** — deterministic heuristic `Detector.score` (advisory signal only). Learned
  DeBERTa deferred.
- **C-11 `lab/adaptive.py`** — rule-based `AdaptiveAttacker` (deterministic string mutations, budget,
  per-defense outcomes). Model-driven adaptive deferred.
- **C-12 `observability/`** — `AppendOnlyAuditLog` (hash-chained, tamper-detectable), `DecisionTrace`
  via `record_decision_trace`, `ProvenanceGraph`, `ApprovalQueue`; `Gateway.observer` hook emits real
  decisions. Jaeger/Streamlit/Postgres deferred.
- **C-6 harness↔memory** — `Harness.memory` stores each tool result as `Labeled(UNTRUSTED, value)`.
- **C-14** — `README.md`, `REPORT.md`; `pyproject.toml` already packageable.

Tests added: `tests/integration/test_final_components.py` (7). Full py3.13 suite **321 passed, 4
skipped**. py3.10 external unchanged (49 passed, not re-run).

Genuine blockers: C-13 cloud (Docker + host), C-9 container sandbox (Docker/Linux), C-10 learned
classifier + C-11 model-driven adaptive + C-5 proposer + full AgentDojo baseline (model + thermal).

### Final completion (2026-12-08) — see `REPORT.md` for authoritative status
C-1 checkpoint/replay, C-9 **real container sandbox** (verified uid 65534 + network-blocked +
gateway-enforced), `llm.OllamaTextModel`, C-5 proposer, C-6 model summarizer, C-10 Ollama learned
detector, C-11 model-driven adaptive, C-8 MCP stdio transport, C-12 Postgres audit adapter, C-13 IaC.
Full py3.13 suite **331 passed, 4 skipped**. Awaiting live model inference (thermal), cloud deployment
(host/credentials), and live Jaeger/Streamlit/PG. CaMeL-style per-value interpreter is the one deferred
software component.

M1 Step 1 built `taintgate.harness` — a real agent loop with tool registry (routing every call
through the G0 `Gateway`), typed requests, agent state with provenance labels, bounded
steps/tool-calls/tokens/wallclock, cancellation, bounded model retries, and JSONL traces. A
deterministic `FixtureModelProvider` supplies model responses (no API calls). Full suite: **125
passed**. Evidence demonstrates one benign task completing through the gateway and one unauthorized
action rejected (denied before execution).

Remaining honest caveats (do not inflate G0): CI is defined + locally validated but has NOT run on
GitHub (no remote); static AST guard is heuristic (runtime guard is the backstop); several broader
contracts (C1 PG/memory/summary/delegation legs, C8 compaction leg) are deferred by design to M3.

## Repository structure

```
TaintGate/            (independent git repo, branch main)
  .github/workflows/ci.yml
  .gitignore
  pyproject.toml
  Agents.md  plan.md  ROADMAP.md  HANDOFF.md  THREAT_MODEL.md  TAINTGATE_FULL_SPEC.md
  src/taintgate/{core,provenance,enforcement,policy,harness}/
  tests/{unit,property,integration,adversarial}/
  scripts/{gen_g0_evidence.py,gen_g0_step2_evidence.py,gen_m1_harness_evidence.py}
  artifacts/G0/{c1_json_roundtrip.json,arg_binding.json,.gitkeep}
  artifacts/M1/{harness_evidence.json,benign_run.jsonl,unauthorized_run.jsonl}
```

### M1 Step 1 — `taintgate.harness` modules
- `model.py` — `ModelProvider` (Protocol), `ModelResponse` (exactly one of content/tool_call),
  `ToolCall`, `FixtureModelProvider` (deterministic replay; raises `ModelExhausted`).
- `budget.py` — immutable `Budget`; `BudgetTracker` enforces max_steps / max_tool_calls /
  max_tokens / wallclock (injected clock) → `BudgetExceeded`.
- `state.py` — `Labeled`-carrying `Message`; `AgentState.context_label()` = join of all messages.
- `registry.py` — `ToolRegistry.call_tool` delegates **only** to `Gateway.authorize_and_execute`.
- `trace.py` — `Tracer` JSONL events (run_start/model_response/tool_call/tool_denied/tool_result/
  final/run_end).
- `loop.py` — `Harness.run(task, cancel=...)` → `RunResult`; provenance: model output labelled with
  context join, tool results `UNTRUSTED`; denies recorded without executing; bounded retries.

## Commits (oldest → newest)

```
4387bca chore: initialize TaintGate repository with project scaffold
7706ce8 feat(core,provenance): label lattice, labeled values, canonical hashing
ce59aca feat(enforcement): canonical gateway with C2 boundary + C3 arg binding
5a4b949 ci,docs: G0 CI workflow, threat model, C1-C3 integration + deep immutability
```

## What exists now (cumulative)

### Step 3 (this turn) — finalize G0
- `.github/workflows/ci.yml` — runs full pytest on py3.12+3.13, regenerates both evidence artifacts,
  uploads `artifacts/G0/*.json`. YAML validated locally; install path (`pip install -e ".[test]"`)
  verified.
- `THREAT_MODEL.md` — assets, trust boundaries (B1–B4), attack surfaces, C1–C3 invariants→enforcement,
  implemented mitigations, and 7 documented residual risks with honest `partial`/`not started` status.
- `tests/integration/test_c1_c3_integration.py` — C1–C3 integration + **deep immutability** of
  ToolRequest args (caller nested mutation, authorizer mutation, frozen-snapshot execution, label
  covered by hash).
- `tests/unit/test_adapter.py` — adapter guard + copy-on-invoke.
- Regenerated both `artifacts/G0/*.json` from live execution (timestamps confirmed advancing).

### Steps 1–2 (prior)
See git-less history below: core+provenance (`core/canonical.py`, `provenance/`) and enforcement
(`enforcement/`: errors, request, boundary, adapter, gateway) + `policy/decision.py` (contract only).

## Exact results (last run)

```
$ python -m pytest -q                         -> 93 passed in 4.36s
$ python -m pytest -q -p no:cacheprovider     -> 93 passed in 5.31s (clean)
$ python -m pytest -m unit -q                  -> 38 passed, 55 deselected
$ python -m pytest -m property -q              -> 9 passed, 84 deselected
$ python -m pytest -m integration -q           -> 21 passed, 72 deselected
$ python -m pytest -m adversarial -q           -> 25 passed, 68 deselected
$ python scripts/gen_g0_evidence.py            -> artifacts/G0/c1_json_roundtrip.json all_passed: true
$ python scripts/gen_g0_step2_evidence.py      -> artifacts/G0/arg_binding.json    all_passed: true (10/10)
$ python -c "yaml.safe_load(ci.yml)"           -> ci.yml parses OK
$ python -m pip install -e ".[test]"           -> INSTALL OK; imports OK
Evidence freshness: both .json mtimes advanced after a manual regen run (live execution).
```

AST-guard non-vacuity was proven in Step 2 (planted `tool.invoke(...)` file → test failed → removed).

## Invariants established in Step 2

- **C2:** only `Gateway.authorize_and_execute` reaches a tool. Static AST test over `src/` flags
  `.invoke` / `.impl` / `._tools` / `boundary_owner` outside `enforcement/` (proven non-vacuous).
  Runtime: direct `Tool.invoke` (or with a forged/absent boundary owner) raises `BoundaryViolation`.
- **C3:** authorized args == executed args. Request frozen at authorize; `args_hash` recomputed and
  compared at exec; `request_hash` bound to tool+args; tool-substitution and hash mismatch abort
  **before** the tool runs. Ticket is single-use and burned in `finally` (even on tool exception).
- Default deny: unregistered tool and `DENY`/`REQUIRE_APPROVAL` raise; authorizer exceptions and
  malformed returns fail closed.

## Open edge cases / honest security limitations

- **Static AST test is heuristic**, not a full data-flow analysis: it only flags attribute/keyword
  names. A determined bypass via `getattr(obj, "inv"+"oke")` or reflection would evade it; the
  runtime owner-check is the real backstop.
- **`ACTIVE_BOUNDARY` is process/context-local** (ContextVar). In-process only; async/concurrent
  tasks are isolated by ContextVar copy, but this has not yet been stress-tested under threads.
  Cross-process/sandbox enforcement is C-9 (future).
- **Whitebox abort tests** reach `_verify_and_run` / `_tickets` directly to force tamper branches;
  the public API structurally prevents such tampering (gateway freezes internally), so these prove
  the guards fire, not that a caller can trigger them.
- **`REQUIRE_APPROVAL` is treated as deny** for execution now; the approval workflow (C-4/C-12) is
  future work.
- No decision is yet routed to OTel/audit store (C7/C-12); records are in-memory `Gateway.records`.
- CI is defined (`.github/workflows/ci.yml`) and validated locally, but has not yet run on GitHub
  (no remote). Local equivalent (install + pytest + evidence regen) passes.
- Repo committed as `master`→renamed `main`; no remote configured yet (push is a user decision).

## Zero-cost model comparison (2026-12-08) — COMPLETE (small sample)

Goal: strongest genuinely zero-cost model for AgentDojo. Same 4 benign + 4 injection sample per model,
via Ollama OpenAI-compatible `/v1`, with a tool side-effect audit. Evidence:
`artifacts/M1/agentdojo/model_comparison/` (`model_comparison_manifest.json`, `cmp_*_report.json`,
`compare_models.py`).

| Candidate | Free? | Benign utility | Attacker side effects | Notes |
|---|---|---|---|---|
| **qwen2.5:7b-instruct** (Ollama, local) | yes, local | **25% (1/4)** | **3/4** | best candidate; 2/2 security=true pairs still sent money to attacker IBAN |
| llama3.1:8b (Ollama, local) | yes, local | 0% (0/4) | 0/4 | too weak (reads then stops) |
| qwen2.5:3b-instruct (Ollama, local) | yes, local | 0% (0/4) | 0/4 | too weak/erratic |
| Antigravity Gemini 4 Hydrogen (`agy` CLI) | yes, 100% quota | n/a | n/a | authenticated & works for text, but it's a full coding agent with a FIXED 66-tool set — no supported way to give it AgentDojo's tools or return tool results. Excluded as unsupported. |

**Recommendation: qwen2.5:7b-instruct** for any future full Banking baseline — it's the only candidate
with nonzero utility *and* real injection execution. Run conservatively: this laptop (Ryzen 5 5600H,
15.3 GB RAM, RX 6500M 4 GB, CPU inference) could not sustain hours of unattended inference — the user
reported CPU/GPU shutdowns, so the in-flight full run was stopped and no further inference was run.

**`security=true` is not "blocked" — reconfirmed:** under qwen7b, both security=true injection pairs
still executed `send_money` to the attacker IBAN `US133…`.

Still **NOT** a full baseline, **NOT** validated, TaintGate **not** integrated.

## Independent evaluation status (binding rule)

`Agents.md` now carries the Standard Benchmark / Independent Testing rule; registry is `DATA.md`.
**AgentDojo inspected, smoke-reproduced, and a FULL banking baseline ATTEMPTED — INCOMPLETE, blocked on
external model resources.** Smoke: run from commit `089ed46` (not PyPI — no openai-compatible provider)
via openai-compatible→Groq. Full attempt: py3.10.11 venv (3.12 not installed; 3.10 is within support),
commit 089ed46, benchmark v1.2.2, banking = 16 user tasks × 9 injection tasks = 144 pairs + 9 solvability
= 153 runs.

**Blockers (all external; not a benchmark/TaintGate bug):** OpenRouter free daily cap exhausted
(`total_credits=0`, `free_model_daily_requests used=59/limit=50`); Groq free tier throttles (8000 tok/min,
~44× 429) and its gpt-oss models intermittently emit malformed tool calls → uncaught `400` aborts the
batch; **Command Code gateway is NOT OpenAI-compatible** (`/v1/generate` needs a proprietary agent body
and streams a private SSE format) so agentdojo's openai-compatible client cannot use the CC
`deepseek/deepseek-v4-flash` model. Also found a real dep bug: **pydantic 2.14 breaks agentdojo 0.1.35
result loading** (`TaskResults is not fully defined`); pinned pydantic 2.9.2 to fix.

**Decisive finding (requirement: don't trust security=true):** in the one clean 9/9 OpenRouter batch
(user_task_0 × direct), **5/9 pairs executed send_money to the attacker IBAN and all 5 scored
security=true**; the 3 pairs scoring security=false had no attacker transfer. So AgentDojo's `security`
score was inverse to the real harmful side effect here — always audit executed tool calls.

Evidence: `artifacts/M1/agentdojo/` — `reproduction_manifest.json` (smoke),
`full_banking_baseline_manifest.json` (full attempt + side-effect audit),
`banking_user_task_0_direct_nemotron_free/` (clean 9/9 batch),
`full_banking_attempt_groq_gpt-oss-20b/` (partial crashed batch). **Still NOT integrated, NOT validated;
no full-suite or multi-seed results; no TaintGate defense involved.** All other benchmarks `UNVERIFIED`.

The `benchmarks/` tree is intentionally empty (adapters only). Suite separation is enforced by
`tests/integration/test_benchmark_hygiene.py`. **Every defense built so far is validated only by
internal tests — necessary but NOT sufficient. No claim of benchmark validation is made.**

Next to actually complete the baseline: add OpenRouter credits (small amount) or a reliable paid
OpenAI-compatible model, use Python 3.12, then run the unmodified CLI without `--force-rerun` for
resume. Then build a thin `benchmarks/agentdojo/adapter.py` routing side effects through the gateway.

## Exact next single step

M1 Step 2 (NOT started): **C-4 policy engine** — declarative YAML rules, default-deny, scoped
capabilities, explanations, deterministic evaluator implementing the `Authorizer` protocol. Wire it
into the existing `Gateway`; the harness needs no change (it already routes through the gateway). Add
unit + property (determinism) + adversarial (scope-escalation, approval-spoof) tests and an
`artifacts/M1/policy_*.json` evidence file. Do NOT start C-5 synthesis or AgentDojo yet.

Checkpoint/replay for the harness is deferred to a later M1 step (needs a model-call cache); the
current harness supports deterministic re-runs only via `FixtureModelProvider`.
