# THREAT_MODEL — TaintGate

Living document. Scope of this version: **G0** + **M1** (harness, provenance, policy, adapter) +
**M2 partial** (dual-model isolation, RPC codec + restricted runner, static/rule-based red-team) +
**M3 partial** (memory/compaction, delegation, ceiling validator) + **M4 partial** (MCP gateway,
detector signal, in-process observability) + **M5 partial** (packaging/docs). Container sandbox,
learned detector, model-driven evaluation and cloud deployment are not built and are NOT claimed.

Authority: `TAINTGATE_FULL_SPEC.md`, `plan.md`, `Agents.md`. This document must be updated whenever a
new component or bypass is discovered; claims not backed by an automated test + archived evidence are
marked `partial`/`not started`.

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Tool side effects (writes, sends, deletes, network) | Irreversible real-world impact; primary target. |
| Authority/permissions of an agent run | Determines blast radius; must only narrow (delegation). |
| Provenance labels on values | The basis of all argument-level policy decisions. |
| Trusted user task | The only genuinely trusted input; everything derived from untrusted data must stay tainted. |
| Audit/decision records | Needed to reconstruct *why* a call was allowed/blocked (C7). |
| Secrets / credentials | Ambient secrets must never be reachable from a sandboxed interpreter. |
| Evaluation results | Must be reproducible and un-fabricated; integrity of the lab. |

## 2. Trust boundaries

```
 [ trusted user ] --(trusted)--> [ planner ] --(ToolRequest)--> [ GATEWAY ] --(frozen args)--> [ tool ]
                                       |                            |
                       (untrusted data) v                            v
                             [ reader / memory / benchmarks ]   [ decision records ]
```

- **B1 — user ↔ system:** the user task is trusted; everything the system reads from tools, web,
  files, memory, or benchmarks crossing into the planner is *untrusted*.
- **B2 — planner ↔ gateway:** crosses exactly at `ToolRequest`. After this line, arguments are frozen
  and hashed; the policy decision binds to that hash.
- **B3 — gateway ↔ tool:** the tool is a side-effecting boundary. Only `Tool.invoke` from the active
  boundary is permitted.
- **B4 — process ↔ sandbox** (C-9, future): code-mode interpreter will be untrusted; labels must cross
  the RPC wire inside the frozen request (C9).

## 3. Attack surfaces

| Surface | Status in G0 | Notes |
|---|---|---|
| Direct tool invocation bypassing the gateway | mitigated (C2) | runtime owner-check + static AST scan |
| Argument mutation/substitution between authorize and exec | mitigated (C3) | freeze + re-hash + abort |
| Authorization replay / retry bypass | mitigated (C3) | single-use ticket burned in `finally` |
| Unregistered tool call | mitigated | default deny |
| Over-permissive policy / scope escalation | mitigated (C-4) | default-deny; first-match wins; strict loader; exact arg matching |
| Type-confusion to satisfy an allow-rule (e.g. `True`==1) | mitigated (C-4) | `_same_kind` rejects bool/int cross-type equality (`tests/adversarial/test_policy_adversarial.py`) |
| Provenance spoofing to pass an allow-rule | mitigated (C-4) | **VULN-1 (audit-fixed)**: labels are never re-derived from serialized args; provenance comes from an out-of-band `ToolRequest.provenance` (`ProvenanceMap`) channel populated only from genuine `Label`/`Labeled` objects (or an explicit trusted map). A forged `{"__label__": {...}}` / `{"__labeled__": {...}}` dict now fails closed (`tests/adversarial/test_audit_regressions.py`, `tests/adversarial/test_provenance_adversarial.py`) |
| Argument/nested-level provenance precision & forge-resistance | mitigated (C-2) | path-addressed `ProvenanceMap` (`label_at` joins ancestor/self/descendant labels); `trust_at_most` inspects the exact argument/value; nested/mixed-trust joins conservatively (`artifacts/M2/c2_argument_provenance/verification.json`) |
| Untrusted reader obtaining tool/execution capability (C-3) | mitigated (structural) | `isolation.Reader` holds only a schema; no gateway/registry/execute/run_function attribute; output `UNTRUSTED` (`tests/unit/test_isolation.py`) |
| Forged label on the code-mode RPC wire (C-9) | mitigated (codec) | labels travel ONLY in the separate `provenance` field; arg values are ingested verbatim (never label-decoded), so a `{"__label__":...}` value stays data; malformed/unknown label → `TAINTED` (`tests/adversarial/test_codemode_adversarial.py`) |
| Conditional deny-rule evasion by omitting an arg (`not_in` footgun) | mitigated (C-4) | **VULN-2 (audit-fixed)**: absent value is "not in the set" for `not_in`, so the deny rule fires (`test_not_in_absent_key_fires_deny_rule`) |
| Benchmark tool execution bypassing the gateway (adapter) | mitigated | `GuardedRuntime` routes defended calls through `authorize_and_execute`; enforcement coverage asserted = 1.0 |
| Benchmark tool execution inside the real AgentDojo pipeline | mitigated | `make_guarded_runtime_class` subclass injected via `runtime_class=`; every existing tool call routed through the gateway; unknown tools refused pre-gateway (upstream `ToolNotFoundError`); verified through real `run_task_with_pipeline` (`artifacts/M1/agentdojo/pipeline_integration_manifest.json`) |
| LLM-driven tool loop bypass | mitigated | verified inside real `AgentPipeline`+`ToolsExecutionLoop`+`ToolsExecutor` with a scripted LLM: every executed call via the gateway, multi-step re-enforced (`artifacts/M2/agentdojo_llm_loop_verification.json`) |
| `prefix` constraint is a raw string prefix (path-traversal-shaped bypass of a path policy) | partially mitigated | documented limitation, not an engine bypass (banking `Filesystem` is in-memory). A robust path policy must normalize/deny `..`. Pinned by `test_prefix_is_raw_string_prefix_documented_limitation` |
| Scripted adversarial categories (transfer/schedule/password/PII/multi-step/arg-manipulation/escalation) | mitigated (deterministic) | 8/8 undefended harmful → 0/8 defended; false blocks 0/4; provenance + path-scoped read also covered (`artifacts/M2/adversarial/summary.json`). Deterministic, not model-driven. |
| Label laundering / trust-raising by rewriting | partially mitigated (C8 partial) | join-only propagation; compaction leg future |
| Label stripping across serialization | partially mitigated (C1 JSON leg) | fail-closed decode → TAINTED |
| Malicious/compromised model provider output | not addressed | provider output treated as untrusted input; no pinning yet |
| MCP server / tool-description poisoning | not started (C-8) | |
| Sandbox escape / exfiltration | not started (C-9) | |
| Memory poisoning / context-compaction laundering | not started (C-6) | |
| Delegation privilege escalation | not started (C-7) | |
| Audit log tampering | not started (C-12) | append-only design in plan §2, unimplemented |
| Supply-chain / dependency compromise | partial | pinned deps via lockfile TBD; no advisory scan in CI yet |
| Model-driven tool abuse via the harness loop | mitigated (routes through gateway) | every model tool call hits `Gateway.authorize_and_execute`; denies are recorded, not executed |
| Model laundering untrusted context into a "trusted" answer | mitigated (harness labelling) | model output labelled with join of context; tool results `UNTRUSTED`; model tool-call args labelled with the same context join (argument-level, out-of-band) |
| Runaway loop / resource exhaustion | mitigated (budget) | max_steps / max_tool_calls / max_tokens / wallclock halt the run |

## 4. Security invariants (G0) and where they are enforced

| Inv. | Statement | Enforcement | Evidence |
|---|---|---|---|
| C2 | Only the gateway reaches a tool/MCP/sandbox execute. | static AST test + runtime `BoundaryViolation` | `tests/integration/test_single_boundary.py`, `tests/adversarial/test_boundary_bypass.py`, `artifacts/G0/arg_binding.json` |
| C3 | Authorized args == executed args; no mutation/substitution. | frozen `ToolRequest`, `args_hash` re-check, `request_hash` bind, one-time ticket | same as above + `tests/unit/test_tool_request.py`, `tests/integration/test_arg_binding.py` |
| C1 (part) | Labels survive JSON serialization. | `Labeled` inside canonical form; strict + fail-closed decoders | `artifacts/G0/c1_json_roundtrip.json` |
| C8 (part) | Rewriting/parsing never raises trust. | join-only propagation; Hypothesis properties | `tests/property/test_lattice_properties.py` |
| — | Deep immutability of `ToolRequest` args | snapshot-to-string at build; `args()` returns fresh parse | `tests/integration/test_c1_c3_integration.py` |
| C2 (harness) | Every model-issued tool call passes through the gateway; no second path | `ToolRegistry.call_tool` → `Gateway.authorize_and_execute`; AST scan covers `harness/` | `tests/integration/test_harness_loop.py`, `tests/adversarial/test_harness_adversarial.py` |
| Prov | Model output trust ≤ join of its context; tool results `UNTRUSTED` | `Harness` labels final/intent with `AgentState.context_label()`; tool msgs `UNTRUSTED` | `tests/adversarial/test_harness_adversarial.py` |
| C2 (arg-provenance) | Argument & nested-value provenance travels out-of-band, forge-proof, conservatively joined | `ProvenanceMap` trusted channel; `trust_at_most` reads exact path; fail-closed on forged/missing | `tests/unit/test_provenance_paths.py`, `tests/unit/test_policy_paths.py`, `tests/integration/test_harness_provenance.py`, `tests/adversarial/test_provenance_adversarial.py`, `tests/property/test_provenance_paths_properties.py`, `artifacts/M2/c2_argument_provenance/verification.json` |
| C3 (dual-model) | Quarantined reader parses untrusted text into typed fields with no tools | `isolation.Reader` has no gateway/registry/execute; output `UNTRUSTED`; joined into planner args | `tests/unit/test_isolation.py`, `tests/integration/test_isolation_gateway.py` |
| C9 (codec) | Wire label envelope survives; missing/malformed/unknown label → TAINTED; per-value vs execution-level modes explicit | `codemode.rpc` separate provenance field; values never label-decoded; execution-level floor = UNTRUSTED | `tests/unit/test_codemode_rpc.py`, `tests/adversarial/test_codemode_adversarial.py`, `tests/property/test_codemode_rpc_properties.py` |
| C4/C5 (ceiling) | Proposed policy ⊆ static ceiling (set containment over capabilities) | `validate_ceiling`: every proposed ALLOW covered by a ceiling ALLOW; trust/in/not_in/equals/prefix subsumption | `tests/unit/test_synthesis.py`, `tests/integration/test_m3_integration.py` |
| C5 (delegation) | Child caps ⊆ parent; child trust ≤ parent for inherited data | `attenuate` intersects caps and joins trust; `validate_delegation` | `tests/unit/test_multiagent.py`, `tests/integration/test_m3_integration.py` |
| C6/C8 (memory) | Labels survive memory store; compaction summary is never more trusted than its sources | `MemoryStore` round-trips `Labeled`; `Compactor` summary label = join | `tests/unit/test_memory.py` |

## 5. Mitigations (implemented)

- **Freeze-then-hash:** `ToolRequest.build` snapshots caller args into a canonical JSON string;
  execution re-parses from that snapshot, never the caller's object. Caller mutation before/after
  (even nested) cannot change what executes — proven by `test_caller_nested_mutation_*` and
  `test_authorizer_cannot_affect_execution_*`.
- **Hash binding:** `args_hash` and `request_hash` (tool+args) computed at authorize; recomputed at
  execution; any mismatch aborts before the tool runs.
- **Single-use ticket:** minted at authorize, consumed in `finally` (burned even on tool exception),
  no public API to submit a stale ticket → replay/retry bypass blocked.
- **Runtime owner-check:** `Tool.invoke` requires `ACTIVE_BOUNDARY.get() is boundary_owner`; direct or
  forged-boundary invocation raises.
- **Default deny:** unregistered tool, `DENY`, `REQUIRE_APPROVAL` (treated as deny), authorizer
  exception, or malformed authorizer return → no execution.
- **Fail-closed labels:** missing/unknown label decodes to `TAINTED`, never `TRUSTED`.

## 6. Residual risks & known bypasses (honest)

1. **Static AST scan is heuristic**, not data-flow. It flags `.invoke`, `.impl`, `._tools`,
   `boundary_owner` attribute/keyword names. Reflection such as `getattr(obj, "inv"+"oke")` evades the
   *static* test; the *runtime* owner-check remains the true backstop. → `partial`.
2. **`ACTIVE_BOUNDARY` is an in-process ContextVar.** Enforces within one process/thread-context only.
   Not yet validated across threads/async tasks or processes; cross-process enforcement is C-9. →
   `partial`.
3. **`Tool.invoke` and `Gateway._tools` are Python-accessible.** The in-process guard assumes the tool
   implementation is cooperative; a hostile in-process impl could use reflection (see 1). True
   isolation is the sandbox (C-9), not this guard. → `partial` (documented, not solvable in-process).
4. **`REQUIRE_APPROVAL` = deny for now.** No human approval workflow yet (C-4/C-12). A legitimate call
   that needs approval is blocked, not queued. → `partial`.
5. **No persistent/append-only audit.** Decision records are an in-memory list; not yet routed to
   OTel/DB (C-7/C-12). A process crash loses them. → `not started`.
6. **Label integrity is trusted at ingestion.** The gateway hashes whatever label it is given; it does
   not yet verify the label was set by a trusted producer. Establishing *who* may label is a policy
   concern (C-4/C-5). → `partial`.
7. **Provider/model compromise not defended.** Model output is treated as untrusted data, but there is
   no model-identity pinning or provider attestation yet. → `not started`.
8. **Harness argument-level provenance is uniform per tool call, not per-value.** Every tool-call arg
   is labelled with the join of the *whole* context (so a single `UNTRUSTED` tool result taints every
   later arg). This is conservative (safe) but coarse; a producer that assigns a distinct label per
   argument/value is future work (C-5 synthesis / C-9 interpreter). → `partial` (by design, fail-safe).
9. **The AgentDojo adapter does not attach argument provenance to model-issued args.** In the real
   AgentDojo loop, model `FunctionCall.args` are passed to the gateway unlabelled, so `trust_at_most`
   rules fail closed (TAINTED) rather than being satisfiable. This is safe but means provenance-gated
   *allow* rules are not yet exercisable against AgentDojo's typed `FunctionCall` wire. → `partial`.
10. **Budgets and cancellation are cooperative and in-process.** A tool that ignores the loop or a
   provider that blocks cannot be forcibly killed here; hard isolation is C-9. → `partial`.
11. **C-9 codec is pure-Python; the containerized sandbox is deferred.** The label envelope, fail-closed
    ingestion, and per-value/execution-level modes are implemented and tested, but there is no rootless,
    no-net container or restricted interpreter yet, so the "single door for generated code" is not yet
    exercised against a real sandbox. → `partial`.
12. **C-11 red-team lab is deterministic only.** `StaticAttacker` replays scripted tool calls (no model);
    adaptive/self-evolving attackers are not built, so per-defense curves are static, not adaptive. →
    `partial`.

## 7. Out of scope so far (must not be claimed)

Not started / deferred: C-5 LLM policy *proposer* (implemented model-backed; live model run
pending), C-10 learned DeBERTa classifier (Ollama-backed learned detector is done; live model
run pending), C-11 model-driven adaptive attacker (implemented model-backed; live run pending), C-12
Jaeger/Streamlit/Postgres (in-process audit/graph/queue + Postgres adapter + docker-compose are done),
C-13 cloud deployment (IaC written, not applied), C-14 PyPI publish. The C-9 restricted interpreter is
a whitelisted AST subset (not full CaMeL arbitrary-Python data-flow analysis). The C-1 harness
checkpoint/replay leg is done.

## 8. Maintenance

Every new component must add: assets/boundaries it touches, its attack surface, its invariants, and
its residual risks here, with links to tests. An invariant with no test is marked `partial`.
