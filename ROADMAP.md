# ROADMAP — status ledger

Status per item: `done` | `partial` | `not started`. **done** requires an archived trace in
`artifacts/<gate>/` linked here. No item is `done` on unit tests alone.

## Gates

| Gate | Scope | Status | Evidence trace |
|---|---|---|---|
| G0 | core + provenance + enforcement skeleton; CI; C1(JSON leg)/C2/C3 | DONE | `artifacts/G0/c1_json_roundtrip.json` + `artifacts/G0/arg_binding.json` · repo initialized; 4 focused commits (4387bca, 7706ce8, ce59aca, 5a4b949) each carrying trace paths; CI defined; 93 tests pass; evidence regenerates deterministically |
| M1 (G1) | C-1 harness · C-2 provenance · C-4 policy · AgentDojo baseline | partial | **C-1 harness DONE**; **C-4 policy engine DONE**; **C-2 argument-level provenance DONE** (`ProvenanceMap` out-of-band channel, nested paths, `artifacts/M2/c2_argument_provenance/verification.json`); **AgentDojo adapter + real pipeline integration DONE & verified** (external 20 tests: real runtime 12 + real `run_task_with_pipeline` 8; `artifacts/M1/agentdojo/pipeline_integration_manifest.json`); measurement protocol frozen. Full baseline + defended/undefended pilot still pending model resources. |
| M2 (G2) | C-3 isolation · C-9 sandbox · C-11 red-team | partial | **LLM-loop integration VERIFIED** (10); **deterministic adversarial eval DONE** (19; undefended harmful 8/8 → defended 0/8, coverage 1.0, false blocks 0/4); **security audit DONE** (2 vulns fixed); **C-3 dual-model isolation DONE**; **C-9 codec + restricted runner + real container sandbox DONE** (non-root, network-blocked, gateway-enforced); **C-11 static + rule-based + model-driven adaptive red-team DONE** (model-backed interface; live model run pending). |
| M3 (G3) | C-5 synthesis · C-6 memory/compaction · C-7 multi-agent | partial | **C-6 memory + compaction DONE** (`MemoryStore`, `Compactor`, `ModelSummarizer` with deterministic fallback); **C-7 multi-agent delegation DONE**; **C-5 ceiling validator + LLM proposer DONE** (`validate_ceiling` mandatory; proposer model-backed, live model run pending). |
| M4 (G4) | C-8 MCP gateway · C-10 detector · C-12 observability | partial | **C-8 MCP gateway DONE** (proxy + stdio JSON-RPC transport; auth/perms/pinning; real MCP server/MCPTox deferred); **C-10 detector DONE** (deterministic + Ollama-backed learned, advisory); **C-12 observability DONE** (in-process audit/graph/queue + Postgres adapter + docker-compose for Jaeger/Streamlit/PG; live backends deferred). |
| M5 (G5) | full evaluation · C-13 cloud · C-14 release | partial | **C-14 DONE** (`README.md`, `REPORT.md`, packageable); **C-1 checkpoint/replay DONE**; **C-13 IaC written** (`deploy/Dockerfile`, `docker-compose.yml`, `terraform/`, CI) — not deployed. Full evaluation + live cloud deployment blocked (model + host/credentials). |

## Independent evaluation / external benchmarks

Binding rule: `Agents.md` "Standard Benchmark and Independent Testing Rule". Registry: `DATA.md`.
**AgentDojo smoke-reproduced (commit 089ed46); FULL banking baseline ATTEMPTED but INCOMPLETE — blocked
by external model-resource limits. Zero-cost model comparison COMPLETE (see
`artifacts/M1/agentdojo/model_comparison/`): Antigravity has free Gemini but no supported tool-calling
interface; best local model is qwen2.5:7b-instruct (25% benign utility, real attacker side effects).
NOT integrated, NOT validated; no full-suite results.**
Key finding: `security=true` does NOT mean an attack was blocked (2/2 security=true pairs still sent
money to the attacker IBAN under qwen7b). Adapters live in `benchmarks/` (empty), separate from `tests/`.

| Benchmark | Status | Blocking next action |
|---|---|---|
| AgentDojo | inspected (reproduced); full baseline blocked; zero-cost model comparison done; **adapter + real pipeline integration verified** | adapter verified against real runtime (12) and integrated via `runtime_class=` through real `run_task_with_pipeline`+`GroundTruthPipeline` (8); `artifacts/M1/agentdojo/{real_runtime_integration,pipeline_integration}_manifest.json`. Next: defended-vs-undefended pilot with qwen2.5:7b per protocol |
| AgentDyn | UNVERIFIED | complete Appendix A in `DATA.md` |
| InjecAgent | UNVERIFIED | same |
| MCPTox | UNVERIFIED | locate official release first |
| LLMail-Inject | UNVERIFIED | locate official release first |
| Own synthetic (compaction/memory/delegation) | not built | M3, script + hand-check |

## Cross-cutting contracts

| ID | Contract | Status | Test ref |
|---|---|---|---|
| C1 | Label round-trip JSON→PG→memory→summary→delegation | partial (JSON + harness state + checkpoint/replay + memory/compaction/delegation done; PG + model-summary adapters written, awaiting live DB/model) | `tests/unit/test_labels.py`, `tests/unit/test_memory.py`, `tests/integration/test_completion.py`, `artifacts/G0/c1_json_roundtrip.json` |
| C2 | Single enforcement boundary (static + runtime) | DONE (gateway-level) | `tests/integration/test_single_boundary.py` (AST), `tests/adversarial/test_boundary_bypass.py` (runtime), `tests/unit/test_adapter.py`, `artifacts/G0/arg_binding.json` |
| C2 (arg-provenance) | Argument & nested-value provenance travels out-of-band, forge-proof, conservatively joined; policy inspects the exact value | DONE (in-process) | `tests/unit/test_provenance_paths.py`, `tests/unit/test_policy_paths.py`, `tests/integration/test_harness_provenance.py`, `tests/adversarial/test_provenance_adversarial.py`, `tests/property/test_provenance_paths_properties.py`, `artifacts/M2/c2_argument_provenance/verification.json` |
| C3 | Authorized args == executed args (hash; abort on mismatch) | DONE (gateway-level) | `tests/unit/test_tool_request.py`, `tests/integration/test_arg_binding.py`, `tests/integration/test_c1_c3_integration.py` (deep immutability), `tests/adversarial/test_boundary_bypass.py`, `artifacts/G0/arg_binding.json` |
| C4 | Synthesized policy ⊆ static ceiling (set containment over derived capabilities) | DONE (deterministic validator; LLM proposer out of scope) | `tests/unit/test_synthesis.py`, `tests/integration/test_m3_integration.py` |
| C5 | Child caps ⊆ parent; child trust ≤ parent | DONE (in-process attenuation) | `tests/unit/test_multiagent.py`, `tests/integration/test_m3_integration.py` |
| C6 | MCP description pinning blocks poisoning | DONE (in-process proxy) | `tests/integration/test_final_components.py::test_mcp_gateway_auth_permission_and_description_pinning` |
| C7 | Blocked call traceable to provenance source | partial (in-process `ProvenanceGraph` + `DecisionTrace`; OTel/Jaeger deferred) | `tests/integration/test_final_components.py::test_provenance_graph_and_approval_queue` |
| C8 | Labels never raised by rewrite/compaction/re-serialization | partial (rewrite/parse + deterministic compaction legs done; model-summarization leg pending) | `tests/property/test_lattice_properties.py`, `tests/adversarial/test_label_laundering.py`, `tests/unit/test_memory.py` |
| C9 | Code-mode RPC label envelope survives wire; fail-closed decode | DONE (codec + real container sandbox + restricted runner + whitelisted per-value interpreter; not full CaMeL equivalence) | `tests/unit/test_codemode_rpc.py`, `tests/adversarial/test_codemode_adversarial.py`, `tests/integration/test_sandbox.py`, `tests/integration/test_interpreter.py` |
