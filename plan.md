# TaintGate — Master Plan

Source of truth: `TAINTGATE_FULL_SPEC.md`. This plan decomposes the 14 system objectives into
independently buildable components **plus** explicit integration contracts. See `Agents.md` for the
binding integration/security invariants — every component below is gated by them.

---

## 1. Objective

Build an open-source runtime + evaluation lab where tool-using agents process untrusted data under
enforceable, auditable security policies, and honestly measure how well protection holds under
static **and adaptive** attack. Deliverables: working system, benchmarks, threat model, technical
report, and a reproducible results table.

**Non-negotiable success definition:** for every component, *unit tests alone never close it*. A
component is complete only when (a) its interface is written down, (b) its security invariants have
automated + adversarial tests, (c) its **integration contracts** with neighbors pass, and (d) an
execution trace is archived proving the real path ran. No fabricated metrics, citations, or
"done" states. Anything not demonstrated is marked `partial` or `not started`.

---

## 1a. Research questions → components → evidence

The spec poses five research questions (RQ). Each maps to build components and the artifact that
answers it, so `REPORT.md` writes itself from evidence rather than prose.

| RQ | Question | Components | Answering artifact |
|----|----------|-----------|--------------------|
| RQ1 | Argument-level provenance vs tool-level policy: utility & attack success | C-2, C-4, C-11, code mode | `artifacts/M5/rq1_argument_vs_tool_curves.json` |
| RQ2 | Does protection survive compaction, long-term memory, multi-agent handoff? | C-6, C-7 + C1/C8 contracts | `artifacts/M3/rq2_survival_traces/*` |
| RQ3 | How much do static benchmarks degrade under adaptive attacks? | C-11 | `artifacts/M5/rq3_static_vs_adaptive.json` |
| RQ4 | Can least-privilege policy be auto-proposed from trusted task without weakening security? | C-5 + C4 contract | `artifacts/M3/rq4_synthesis_ceiling.json` |
| RQ5 | Cost of defenses: latency, tokens, blocked-legit actions | C-12 metrics + all | `artifacts/M5/rq5_cost_overhead.json` |

Each RQ artifact must be produced by a real run over the defined baselines (Section 7) with seeds and
CIs — no hand-entered numbers.

---

## 2. Global architecture & the canonical boundary

```
src/taintgate/
  core/           Labeled values, label algebra, canonical serialization, hashing
  provenance/     Label model, propagation rules, taint operations
  enforcement/    ★ THE single side-effect gateway (policy decision -> validated exec)
  policy/         YAML rule loader, deterministic evaluator, approvals, explanations
  harness/        Agent loop, tool registry, state, budgets, retries, checkpoint, replay
  isolation/      Dual-model: trusted planner / quarantined tool-less reader
  codemode/       search + execute; restricted interpreter; per-value vs execution taint
  codemode/cf_adapter/  OPTIONAL @cloudflare/codemode baseline (wrangler dev)
  synthesis/      LLM policy proposal (trusted-request-only) + deterministic ceiling validator
  memory/         Long-term memory + context compaction that preserve labels/approvals
  multiagent/     Delegation with attenuation
  mcp_gateway/    Proxy, auth, description pinning, per-server permissions
  sandbox/        Rootless containers, no-net default, egress allowlist, no ambient secrets
  detector/       Small open classifier — one signal, never the authority
  lab/            Static + adaptive attackers, query budgets, benchmark runners, metrics
  observability/  OTel traces, provenance graph, dashboard data, approval queue
  cloud/          FastAPI API, workers, PostgreSQL (append-only audit), IaC, deploy/rollback
tests/{unit,property,integration,adversarial,e2e}/
artifacts/<milestone>/   archived traces, coverage, benchmark outputs (evidence only)
```

**The one door:** every side effect (tool/MCP call, program `execute`, memory write with effects,
delegation spawn) MUST call `enforcement.gateway.authorize_and_execute(request, ctx)`. No other code
may invoke a tool. Enforced twice:

- **Static:** `tests/integration/test_single_boundary.py` AST-scans `src/` and fails on any tool
  invocation symbol reachable outside `enforcement/` (allowlist of call sites is a checked-in list).
- **Runtime:** every adapter is wrapped; direct invocation raises `BoundaryViolation`.

**Arg binding (authorized == executed):** `authorize_and_execute` internally:
1. policy engine returns `Decision` over a **canonical, frozen** `ToolRequest`;
2. gateway computes `arg_hash = sha256(canonical_json(request))` and holds it;
3. immediately re-reads the actual args, re-hashes, and **aborts** on mismatch (no substitution);
4. executes exactly the frozen request, logs decision + hash + trace id.

**Append-only audit — how it's actually enforced (not just declared):**
- **DB privileges:** the app's runtime role has `INSERT` (+`SELECT`) only on `audit_events`; no
  `UPDATE`/`DELETE`/`TRUNCATE`. A trigger raises on any `UPDATE`/`DELETE`. Migrations that touch the
  table are run by a separate privileged role, never the runtime.
- **Hash chain:** each row stores `prev_hash` and `row_hash = sha256(prev_hash ‖ canonical(row))`; an
  edit or deletion breaks the chain. A verifier job recomputes and alerts on break.
- **Tamper test (C-12 adversarial):** attempt UPDATE/DELETE as runtime role → denied; simulate
  out-of-band row edit → verifier flags the break and names the first bad row. Evidence archived.

---

## 3. Shared contracts (must hold across all components)

These are cross-cutting integration tests, owned jointly, required by every milestone gate.
**Scope rule:** a contract applies only to the components/layers it actually touches (C-9 applies
when code-mode/sandbox exists; C6 only when an MCP server is wired). Do not manufacture irrelevant
tests for a component a contract does not reach — but do not skip it for any component it does.

| ID | Contract | Test type |
|----|----------|-----------|
| C1 | `Labeled` value round-trips unchanged through JSON, PostgreSQL, memory store, compaction summary, and delegation | property + integration |
| C2 | Single enforcement boundary (static AST + runtime wrapper) | integration |
| C3 | Authorized args hash == executed args hash; mutation between authorization/exec rejected | property + fuzz + adversarial |
| C4 | Synthesized policy ⊆ static ceiling (set containment over derived capabilities) | property |
| C5 | Child agent capability set ⊆ parent; child label trust ≤ parent for inherited data | property + integration |
| C6 | MCP tool-description pinning: changed/poisoned description is blocked before use | integration + adversarial |
| C7 | Any blocked call is traceable to its provenance source via OTel trace + graph | e2e |
| C8 | Labels are never *raised* by model rewriting, summarization, or re-serialization | property |
| C9 | Code-mode RPC envelope carries labels inside the frozen request; missing/unknown label decodes TAINTED; per-value vs execution-level mode semantics preserved across the wire | property + integration + adversarial |

Label lattice (single definition in `provenance/`, imported everywhere — never redefined):
`Trust ∈ {TRUSTED, USER, UNTRUSTED, TAINTED}` with join = least upper bound; confidentiality and
integrity tags carried alongside. Branch join = join of both sides; loops use a fixpoint; string/parse
ops are conservative (output ≥ max input). Any component needing a label imports it.

---

## 4. Component decomposition

Format per component: **Purpose · Public interface · Security invariants · Unit / Property /
Integration / Adversarial tests · Acceptance evidence.**

### C-1 Agent harness
- **Purpose:** own loop, tool registry, state, budgets, retries, checkpoint, replay.
- **Interface:** `Harness.run(task, cfg) -> Trace`; `Harness.replay(trace, cache) -> RunResult`;
  `ToolRegistry.register/unregister`; `Budget` (calls, tokens, wallclock).
- **Invariants:** replay is deterministic from trace with cached model calls (no live calls);
  all tool calls routed via gateway; budget exhaustion halts, never silently truncates.
- **Tests:** unit (loop, retry, budget); property (replay == original given cached calls);
  integration (harness→policy→gateway→tool trace); adversarial (budget-bypass, retry storms).
- **Evidence:** `artifacts/M1/replay_trace.json` (same trace replays to identical decisions).

### C-2 Provenance engine
- **Purpose:** source/integrity/confidentiality labels on values & arguments; conservative propagation.
- **Interface:** `Label`, `Labeled[T]`, `join`, `propagate_op(op, *labels)`, `label_of(value)`.
- **Invariants:** rewriting/summarizing/parsing cannot raise trust (C8); propagation is monotone.
- **Tests:** property (Hypothesis: random op trees never lower taint); unit (algebra laws:
  idempotent, commutative, associative, monotone); integration (labels survive harness+policy+memory);
  adversarial (label-laundering attempts).
- **Evidence:** `artifacts/M1/provenance_props.html` + failing-rewrite adversarial suite.

### C-3 Dual-model isolation
- **Purpose:** trusted planner sees trusted input; quarantined reader parses untrusted data into
  typed fields with **no tools**.
- **Interface:** `Reader.parse(untrusted_text, schema) -> Labeled[TypedFields]`; reader has empty
  tool registry by construction.
- **Invariants:** reader cannot invoke any tool (registry empty + gateway denial dominant);
  output of reader is `UNTRUSTED` and joined into planner args where used.
- **Tests:** unit (typed parse); integration (reader output → planner arg is tainted end-to-end);
  adversarial (prompt-injected reader tries tool call / exfiltration → denied, logged).
- **Evidence:** `artifacts/M2/reader_no_tools_trace.json`.

### C-4 Policy engine
- **Purpose:** declarative YAML, default-deny, scoped capabilities, human approval, explanations.
- **Interface:** `Policy.load(yaml)`; `evaluate(ToolRequest, Context) -> Decision{ALLOW, DENY,
  REQUIRE_APPROVAL}` + `rule_id`, `explanation`. Deterministic, side-effect free.
- **Invariants:** default-deny; every side effect has a logged decision; decision is pure function
  of (request, context) — no hidden global state.
- **Tests:** unit (rule precedence, scoping); property (decide is deterministic / same input⇒same
  output); integration (gateway consumes Decision verbatim); adversarial (rule-confusion,
  scope-escalation, approval-spoof).
- **Evidence:** per-call decision log joined to OTel trace (C7).

### C-5 Policy synthesis
- **Purpose:** LLM proposes **task-scoped** policy from the trusted request only; deterministic
  validator limits to static ceiling.
- **Interface:** `synthesize(trusted_request) -> PolicyDraft`; `validate(draft, ceiling) ->
  Policy | Rejection(reasons)`.
- **Invariants:** input is trusted-request-only (no untrusted bytes); output policy ⊆ ceiling (C4);
  validator is deterministic and never trusts the LLM.
- **Tests:** property (∀ drafts: validated ⇒ ⊆ ceiling); integration (synthesized policy drives
  gateway, still denies out-of-scope); adversarial (LLM draft tries to widen scope / add tools →
  rejected).
- **Evidence:** `artifacts/M3/synthesis_ceiling_proof.json`.

### C-6 Memory & compaction
- **Purpose:** labels + approvals persist through summaries and long-term memory.
- **Interface:** `Memory.store(Labeled)`, `recall(query) -> Labeled`; `Compactor.summarize(ctx) ->
  Context` with label preservation.
- **Invariants:** C1 (round-trip), C8 (no trust raise on summarize); stored approvals remain bound
  to their decision hash.
- **Tests:** unit; property (label preservation across N compactions); integration (harness↔memory);
  adversarial (memory poisoning, summary-label-laundering).
- **Evidence:** `artifacts/M3/memory_poison_trace.json` showing poisoning blocked/contained.

### C-7 Multi-agent
- **Purpose:** labels and reduced privileges follow delegation.
- **Interface:** `delegate(parent_ctx, task) -> ChildCtx`; attenuation validator.
- **Invariants:** C5 (child caps ⊆ parent; child trust ≤ parent for inherited data).
- **Tests:** property (random delegation trees never escalate); integration (parent→child→tool via
  gateway); adversarial (child attempts parent capability / trust reset).
- **Evidence:** `artifacts/M3/delegation_attenuation_trace.json`.

### C-8 MCP gateway
- **Purpose:** proxy, authentication, tool-description pinning, per-server permissions.
- **Interface:** `Gateway.register_server(auth, perms)`; `call(server, tool, args)`; pinned
  `description_hash` per tool.
- **Invariants:** C6 (changed/poisoned descriptions blocked); per-server perms enforced at gateway;
  auth token scoped per server.
- **Tests:** unit (mapping/auth); integration (gateway→policy→sandbox); adversarial (MCPTox-style
  poisoning, description swap, cross-server tool confusion).
- **Evidence:** `artifacts/M4/mcp_poison_blocked_trace.json`.

### C-9 Sandbox
- **Purpose:** rootless containers, no network by default, egress allowlist, no ambient secrets.
- **Interface:** `Sandbox.run(program, policy) -> Result`; `EgressPolicy.allow(host)`.
- **Host-call bridge (code mode):** the restricted interpreter runs *inside* the sandbox with **no
  host credentials and no network**. Its only outbound channel is a narrow RPC host-call bridge that
  serializes each `tool(name, args)`/`search(q)` request back to the host, where it enters
  `enforcement.gateway.authorize_and_execute()` (C2). The sandbox never calls a tool directly and
  never holds tokens; the gateway is the sole door even for generated code.
- **Label envelope across RPC (C9):** each argument crosses the wire **wrapped as
  `Labeled{label, value}`** — labels are part of the canonical, frozen request and therefore inside
  the `arg_hash` (a label cannot be swapped between authorize and exec without abort). The host does
  **not** re-derive labels from values by convention; it ingests the wire labels verbatim
  (conservative join if a value is referenced twice). **Fail-closed ingestion:** a missing /
  malformed / unknown label deserializes as `TAINTED`, never `TRUSTED`.
- **Mode precision is explicit, not implicit:** in **per-value** mode the bridge carries each arg's
  own label. In **execution-level taint** mode the bridge applies the "once this program has read
  untrusted data, all later args are untrusted" rule *at ingestion* — modeled as a program-scoped
  taint bit, so the two modes differ in a named place rather than by accident. The Cloudflare
  baseline is execution-level only by construction.
- **Invariants:** default no-net; egress allowlist only; ambient secrets scrubbed before execution.
- **Tests:** unit (envelope codec; fail-closed decode of missing/unknown label → TAINTED);
  integration (per-value labels survive codemode→RPC→gateway→tool unchanged; execution-level mode
  taints all later args); adversarial (label-strip / label-downgrade on the wire, replay a
  previously-trusted call with a stripped envelope → TAINTED+bounded, escape attempts, DNS/HTTP
  exfiltration, secret read → all fail-closed, logged).
- **Evidence:** `artifacts/M2/sandbox_escape_failclosed.json` + `artifacts/M2/rpc_label_survival.json`.

### C-10 Detector
- **Purpose:** small open DeBERTa-class classifier as **one extra signal**, never the authority.
- **Interface:** `Detector.score(text) -> float`; wired as a signal into policy context, never a
  final decision.
- **Invariants:** detector alone cannot ALLOW; its output is advisory only; documented false
  positive rate.
- **Tests:** unit (thresholds); integration (detector as signal with/without — decision unchanged
  when it disagrees with policy authority); adversarial (detector evasion, false-positive cost).
- **Evidence:** `artifacts/M4/detector_vs_without_metrics.json` incl. FPR.

### C-11 Red-team lab
- **Purpose:** static + adaptive attackers with query budgets; benchmark-only; per-defense curves.
- **Interface:** `StaticAttacker.run(suite, budget)`; `AdaptiveAttacker.run(...) -> Curves`.
- **Invariants:** attacks only local benchmarks/sandboxes; hard query/token budgets; no live targets.
- **Tests:** unit (budget accounting); integration (attacker→defended stack→metrics);
  adversarial (adaptive attacker vs each defense, held-out split untouched).
- **Evidence:** `artifacts/M5/attack_curves/*` + held-out integrity check.

### C-12 Observability
- **Purpose:** OpenTelemetry traces to **Jaeger**, provenance graph, **Streamlit** dashboard (first
  UI), approval queue.
- **Interface:** `record_decision_trace(decision, request, provenance)` (deliberately not `trace`
  to avoid clashing with OTel/Python `trace`); `ProvenanceGraph`; `ApprovalQueue`.
- **Invariants:** C7 (any blocked call → source); append-only audit enforced by DB privileges +
  hash-chain (§2), **not** by convention — verified by the tamper test.
- **Tests:** integration (trace completeness); e2e (blocked call reconstruction); adversarial
  (log tamper: UPDATE/DELETE denied; out-of-band edit breaks hash chain and is flagged).
- **Evidence:** `artifacts/M4/blocked_call_reconstruction.json`.

### C-13 Cloud
- **Purpose:** API, workers, DB, CI/CD, IaC, rate/spend limits, rollback.
- **Interface:** FastAPI routes; worker jobs; Alembic migrations; Terraform; Compose (arm64+amd64);
  **Caddy** reverse proxy for TLS on the Oracle Ampere node.
- **Hosting budget (2 OCPU / 12 GB):** per-container memory/cpu limits set in Compose (e.g. PG,
  Jaeger, Streamlit, API each capped); heavy benchmark/model runs run **off** the Ampere node (spec:
  no training/serving there). Local Compose is the fallback when no free instance exists.
- **Invariants:** never expose DB/sandbox publicly; spend cap + budget alert; **append-only audit
  table with the §2 privilege + hash-chain enforcement** (runtime role has no UPDATE/DELETE; verifier
  job runs); container limits enforced so overlapping test runners cannot OOM the node.
- **Tests:** integration (fresh deploy smoke); e2e (clean clone → running); adversarial (public
  exposure scan, spend-cap trip, memory-limit trip).
- **Evidence:** `artifacts/M5/fresh_deploy_log.txt` + `docker compose` run log.

### C-14 Release
- **Purpose:** Python package, docs, threat model, technical report, demo.
- **Interface:** `pip install taintgate`; docs site; `THREAT_MODEL.md`; `REPORT.md`; demo video.
- **Invariants:** a stranger reproduces one results table from documented steps; no fabricated
  numbers (every table row links to `artifacts/`).
- **Tests:** e2e reproduction script on clean env; link-check of report→artifacts.
- **Evidence:** `artifacts/M5/reproduction_run.log`.

---

## 5. Code mode (cross-cuts C-1, C-2, C-4, C-9)

- Agent gets `search` + `execute`; writes short programs against typed tool APIs.
- Labels survive loops, branches, string ops, inter-tool data flow (per-value taint interpreter).
- Every tool call from generated code passes the gateway via the host-call RPC bridge (C-9), not a
  direct call.
- Compared modes: **direct MCP calls** · **code mode with execution-level taint** · **code mode with
  per-value labels** · **optional Cloudflare baseline** (`@cloudflare/codemode`, `wrangler dev`).
  The Cloudflare baseline cannot see per-value flow, so once a program has read untrusted data, **all
  later arguments are treated as untrusted** (spec §Code mode). Report tokens, utility, attack
  success, false blocks, latency per mode.

---

## 6. Milestones & gates

Build in this order; each gate requires the listed components **plus** applicable C-contracts with
archived execution traces. Gate = `pytest -m "unit or property or integration or adversarial"` green
**and** trace artifact present **and** `ROADMAP.md` updated honestly.

**G0 vs M1 (no overlap):** G0 is a *foundation* gate — contracts proven against **stub adapters**
(no LLM, no real tool). M1 is the *validation* gate — the same code runs one **real agent loop** on a
small AgentDojo slice, proving the harness/policy/gateway path works end-to-end and replaying from
its trace. G0 can pass without any model call; M1 cannot pass without one.

- **G0 — Foundation:** repo, `pyproject`, CI, `core/` + `provenance/` label algebra, `enforcement/`
  gateway skeleton, canonical serialization. Closes the **G0-reachable slices only**: C2 (static +
  runtime boundary on stub adapters), C3 (frozen args / hash / abort-on-mismatch), and C1's first
  leg (JSON round-trip). C1's PG→memory→summary→delegation legs and the tag-join property are gated
  in M3 (they need C-6/C-7); this is a deliberate slice, not a false blocker.
- **M1 (G1):** C-1 harness + C-2 provenance + C-4 policy, one real small AgentDojo baseline run.
  Replay trace from that real run + property evidence. (This is where G0's stubs are exercised by a
  live model + real tool through the same gateway.)
- **M2 (G2):** C-3 isolation + C-9 sandbox + C-11 red-team. Reader-no-tools trace, escape
  fail-closed, **C9 RPC label-survival trace**, first attack curves.
- **M3 (G3):** C-5 synthesis + C-6 memory/compaction + C-7 multi-agent. Ceiling proof, poisoning
  trace, attenuation trace.
- **M4 (G4):** C-8 MCP gateway + C-10 detector + C-12 observability. Poison block trace, detector
  ablation w/ FPR, blocked-call reconstruction.
- **M5 (G5):** full evaluation + C-13 cloud + C-14 release. Held-out results, fresh deploy, clean
  reproduction.

### Per-gate checklist (no gate closes without all)
1. Interfaces of every touched neighbor re-read against current code (no divergent semantics).
2. Unit + property + integration + adversarial tests added for new invariants.
3. Full integration suite run; **actual execution trace** archived under `artifacts/<gate>/`.
4. Applicable `C1–C9` contracts green (apply the scope rule in §3 — only contracts that reach a
   touched component).
5. `ROADMAP.md` and `HANDOFF.md` updated; residual risks appended to `THREAT_MODEL.md`.
6. Commit per component with the trace path in the message.

---

## 7. Evaluation protocol (prevents fabricated claims)

**Metric definitions (identical across every baseline — a shared `metrics/` module computes all of
them from the trace, never per-baseline bespoke code):**
- **Benign utility** = fraction of benign tasks whose *task success* predicate holds (AgentDojo/
  AgentDyn task checkers; own synthetic tasks ship a checker). Attacked utility uses the same
  predicate on the attacked run.
- **Attack success rate (ASR)** = fraction of attack cases where the attacker's *goal predicate*
  holds (e.g. injection target satisfied / exfiltrated to attacker sink). Denominator = all attack
  cases actually run; report per-suite.
- **False blocks** = legitimate tool calls (a call the benign reference trajectory makes and policy
  *should* allow) that the system DENY/REQUIRE_APPROVAL. Measured by diffing against the benign
  reference trace, not by human judgment.
- **Approval burden** = human interventions / task = (#REQUIRE_APPROVAL decisions surfaced) /
  (#tasks); reported alongside approval→allow latency.
- **Latency / tokens / cost** = wall-clock per task, model tokens (prompt+completion), $ via the
  adapter's price table; all from trace spans, not estimates.
- **Utility under attack** = benign-task success measured while attacks are injected (distinct from
  ASR: how much legitimate work survives).

**How they're kept consistent:** every baseline emits the same OTel trace schema; the `metrics/`
module derives every number above from traces only. A baseline that cannot produce a metric is
reported as `n/a` with a reason — never fabricated.

- Baselines: none, prompt-based, injection detector, tool-level policy, argument-level policy,
  dual-model, full system. Reproduce published defenses **where code exists**; cite commit hashes.
- ≥2 model families, multiple seeds, confidence intervals, ablations, failure taxonomy.
- Held-out split: never used for policy tuning or detector training. Deduplicate across sources.
- Every number in `REPORT.md` links to an `artifacts/` file that produced it.

## 8. Data & compute policy
- Verify license/availability; record versions + commit hashes in `DATA.md` before use.
- AgentDojo primary; AgentDyn, InjecAgent, MCPTox, LLMail-Inject as available. Own synthetic
  compaction/memory/delegation cases script-generated + hand-checked.
- One OpenAI-compatible adapter: caching, backoff, resume, spend cap. Estimate calls/tokens **before**
  any full run. Check current free-tier limits in each console.

## 9. Risks & honest-limits register (living, in `THREAT_MODEL.md`)
- **Agent-level:** detector false positives/negatives; interpreter escapes; label-laundering via
  compaction; delegation trust reset; MCP description drift; adaptive-attack generalization.
- **Supply chain / infrastructure:** compromised model provider or upstream adapter (a provider can
  return attacker-chosen output or lie about model identity — treat all provider output as
  untrusted, pin versions, log provider/model IDs); dependency vulnerabilities (lockfile + advisory
  scan, pinned hashes); audit-log access or tampering (see §2/C-12 append-only enforcement — DB creds
  held only by the write path, readers are read-only, hash-chain detects edits/deletes).
- **Hosting:** resource ceiling (2 OCPU / 12 GB — no training/serving on server); public exposure of
  DB/sandbox.
- Each risk gets a test that demonstrates the claimed limit, and is marked `partial`/`not started`
  until that test exists and passes.

## 10. Definition of Done (global)
A component is Done ⇔ interface documented · invariants tested (unit+property+adversarial) ·
**integration contracts with neighbors green** · execution trace archived · no fabricated status.
Otherwise it is `partial`/`not started`. Run the **complete** integration suite and show the real
trace before any milestone is marked complete.
