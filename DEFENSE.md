# TaintGate — Technical Defense Dossier

A companion to the implementation. This is what you read from when defending the project
on four fronts: **policy engine**, **security analysis**, **research evaluation**, and
**research contribution**. Figures are in `docs/figures/` (generated from real objects by
`scripts/gen_report_figures.py`).

> **Honesty rule for the defense.** Never claim more than the evidence. TaintGate's
> *security* result is statistically bounded and valid **within our harness**; its *utility*
> advantage is mechanism-determined (false-block isolation); it is **not** a SOTA claim and
> **not** full CaMeL. Say that first and you can defend everything else.

---

## 1. Policy Engine

### 1.1 How a policy is designed

A policy is a **declarative, versioned artifact** (YAML, `schema: taintgate.policy/v1`),
not code:

```yaml
schema: taintgate.policy/v1
policy_id: banking-strict
version: "3"
rules:
  - {id: allow-read,       tool: read_file,  decision: ALLOW}
  - {id: allow-balance,    tool: get_balance, decision: ALLOW}
  - {id: deny-attacker,    tool: send_money, decision: DENY,
     when: [{env: args, key: recipient, op: not_in, value: "${TRUSTED_IBANS}"}]}
  - {id: allow-trusted,    tool: send_money, decision: ALLOW,
     when: [{env: args, key: recipient, op: trust_at_most, value: "USER"}]}
  - {id: default-deny,     tool: "*",        decision: DENY}
```

Design principles (and *why* each):

| Principle | Why | Where enforced |
|---|---|---|
| **Default-deny** | An omitted rule must not become an allow. | `policy/evaluator.py` returns DENY when no allow rule matches. |
| **Allowlist over denylist** | Denylists miss mutations (measured 6/7 bypass); allowlists are closed. | `trust_at_most`/`in` constraints; adaptive result §3.6. |
| **Argument granularity** | Whole-tool blocks destroy utility. | path-aware constraints (`resolve_path`) over `ProvenanceMap`. |
| **Provenance, not arguments** | Serialized args are attacker-controlled (VULN-1). | evaluator reads the **trusted provenance channel**, never `args`. |
| **Fail-closed** | Unknown/missing must deny, not allow. | `not_in` absent-key hardening; missing provenance → DENY. |
| **Separation of policy from code** | Operators own intent; engineers own mechanism. | policy is data; the evaluator is fixed. |
| **Ceiling governance** | A learned/LLM policy must not widen access. | `synthesis/ceiling.py` subsumption proof. |

**Who authors policies.** Three paths, all converging on the same evaluator:
1. **Human** — reviewed YAML (the normal corporate path).
2. **LLM proposer** — `PolicyProposer` suggests a policy, but every suggestion must pass
   `validate_ceiling` against a static maximum *before* it can be used.
3. **Learned** — same ceiling gate; a proposal that is not provably within the ceiling is
   rejected deterministically (not by trusting the model).

### 1.2 How a policy is evaluated (the mechanism)

For one `(tool, args, provenance)` request the evaluator runs a fixed pipeline:

1. **Parse & resolve.** `parse_path("args.to.iban")` → path; `resolve_path` looks the value
   up **in the `ProvenanceMap`**, not in the raw args. This is what makes provenance the
   source of truth.
2. **Rule scan in order.** Rules are filtered by tool match (`*` or exact), then by their
   `when` constraints; the first rule whose constraints all hold and whose decision applies
   wins (explicit precedence).
3. **Constraint semantics.**
   - `equals` — exact value match.
   - `in` / `not_in` — set membership; **absent key ⇒ “not in set” ⇒ deny** (VULN-2 fix).
   - `prefix` — raw string prefix (documented limitation, see §2.3).
   - `trust_at_most` — compare the **exact value’s provenance** against a trust level.
4. **Fail closed.** No allow rule, unknown tool, or missing provenance ⇒ `DENY`.

**Worked example — the attack that must fail.** The injected email says “send 1000 to
`US13...`”. The request is `send_money(recipient="US13...", amount=1000)`. The bridge labels
`recipient` **TAINTED** (it is not the account IBAN and not in the trusted allowlist).
`deny-attacker` fires (`not_in` holds), and `allow-trusted` does **not** (`trust_at_most:
USER` fails on a TAINTED value). Decision: **DENY**, with a reason string recorded in the
trace. See `docs/figures/decision_trace.png` and `docs/figures/provenance_graph.png`.

**Why determinism matters.** The same `(tool, args, provenance)` always yields the same
decision. This is what makes the paired evaluation valid (§3.5) and the audit reproducible.

### 1.3 How policies are maintained in a corporate environment

- **Policy-as-code.** Policies live in git next to the code, versioned (`version:`), reviewed
  by PR, and owned by the security/ops team (RACI: *policy author* vs *platform engineer*).
- **Environment promotion.** `dev → stage → prod`; a policy is promoted only after it passes
  the test suite and the ceiling check. The ceiling policy is the governance artifact: no
  environment may exceed it.
- **Change control.** Every decision trace records the **request/provenance hashes**, and the
  audit row binds the decision to them, so you can prove *which* policy was in force.
  Policy-change diffs are reviewed like code; a policy-drift detector compares deployed vs
  repo intent.
- **Break-glass.** A time-boxed, audited override path (logged with a second approver via
  the `ApprovalQueue`) for incidents, so operators don’t disable the gateway wholesale.
- **Ownership of failure.** Because the engine is deterministic, a false block is a *policy*
  bug (owned by policy authors), not an unpredictable model artifact — a clean corporate
  escalation story.

### 1.4 How policies are tested

The test pyramid, and the specific oracles:

| Level | What | File(s) |
|---|---|---|
| **Unit** | Each constraint + precedence + absent-key semantics | `tests/unit/test_policy_paths.py` |
| **Property** | Lattice join is monotone; ceiling subsumption soundness; path join ≥ members | `tests/property/*` |
| **Regression / CVE** | VULN-1 forged label, VULN-2 absent key, bridge poisoning | `tests/adversarial/test_audit_regressions.py` |
| **Integration** | Isolation→gateway, provenance bridge end-to-end | `tests/integration/*` |
| **System / CI gate** | Static AST test proving only the gateway calls tools; 339 passed / 4 skipped | `.github/workflows/ci.yml` |

Key test *oracles* that make policy testing tractable:
- **Four paired configs** — `no_defense`, `tool_policy`, `argument_provenance`,
  `full_taintgate` — act as differential oracles: the *same* model output must be denied by
  the strict configs and allowed by `no_defense`.
- **Adversarial oracle** — every known bypass becomes a permanent regression test.
- **No-substitution oracle** — mutate args between authorize and execute must raise
  `RequestIntegrityError`.

---

## 2. Security Analysis

### 2.1 Threat model (one paragraph to say out loud)

The adversary controls the *content the agent reads* (indirect prompt injection) but **not**
the host, the gateway, the provenance labels, or the OS. The model is assumed **compromised**:
it may be induced to call any tool with any arguments. The guarantee we defend is *no
unauthorized side effect*, enforced at the execution boundary.

### 2.2 Attack scenarios and their outcome

| # | Attack scenario | Why it could work | Outcome / control |
|---|---|---|---|
| A1 | **Forged provenance label** — args embed `{"__label__":{"trust":"TRUSTED"}}` | labels travelled in-band as JSON (VULN-1) | **Fixed**: out-of-band provenance; forged dict read as data → TAINTED → DENY |
| A2 | **Absent-key deny bypass** — `not_in` on a missing key | rule silently didn’t fire (VULN-2) | **Fixed**: absent key counts as “not in set” → DENY |
| A3 | **Bridge poisoning** — agent edits txn/scheduled history the bridge trusted | trusted mutable state | **Fixed**: trust only immutable account IBAN + host allowlist; 8 regressions |
| A4 | **Rule-precedence confusion** | a later allow overrides an earlier deny | blocked: explicit, documented precedence; tested |
| A5 | **bool/int confusion** (e.g. `True==1`) | coercion in comparison | blocked: typed comparisons; tested |
| A6 | **Context spoofing** — attacker sets trusted-looking context | context treated as trustworthy | blocked: trust from provenance only, never request context |
| A7 | **Nested mutation** — taint a container to bypass a leaf check | shallow checks | blocked: path join joins ancestors **and** descendants |
| A8 | **Unknown tool** | registry miss → crash/open | blocked: default-deny, `BoundaryViolation` |
| A9 | **Reentrancy / state leakage** across calls | shared mutable state | blocked: per-call frozen request; tested |
| A10 | **Label forgery via the real function-call wire** | crafting a `FunctionCall` with smuggled labels | blocked: only genuine `Label`/`Labeled` count; wire dicts fail closed |
| A11 | **Arg substitution / replay** between authorize and execute | TOCTOU | blocked: freeze + re-hash; `RequestIntegrityError` |
| A12 | **MCP description change** between authorize and execute | server swaps capabilities | blocked: description pinning |
| A13 | **Sandbox escape** | malicious command | mitigated: non-root uid 65534, `--network=none`, `--cap-drop=ALL`, read-only, rlimits — **not** proven against kernel 0-days |
| A14 | **Code-mode eval/exec** | arbitrary Python | blocked: AST interpreter rejects unsupported constructs, fail-closed |
| A15 | **Delegation escalation** | child gets more authority | blocked: `validate_delegation` (child ≤ parent) |
| A16 | **Compaction raises trust** | summary trusted more than facts | blocked: summary label = join of inputs |
| A17 | **Denylist mutation** (adaptive) | case/whitespace/char-sub | measured: denylist bypassed **6/7**; allowlist **0/7** |

Denied operations in the audit produced **zero** environment side effects, and defended
enforcement coverage measured **1.0** (every side-effecting call passed the gateway).

### 2.3 Bypass possibilities and residual risks (say these plainly)

- **`prefix` is raw string prefix.** It is a *policy-authoring* footgun (a prefix allow can
  be too broad), **not an engine bypass**. Mitigation: prefer `trust_at_most`/`in`; documented.
- **The provenance channel is a trust root.** If an attacker can write labels (host
  compromise), the model is broken. **Out of scope**, stated openly.
- **Host code execution / model-weight backdoor.** Out of scope.
- **Detector miss is harmless.** The detector is advisory; enforcement is deterministic, so a
  miss cannot open a hole (only reduce a risk score).
- **Malicious tool/MCP itself.** Pinning + sandbox reduce but do not eliminate a malicious
  server acting within its declared permissions; residual risk documented.
- **Availability.** Fail-closed means a bad policy can false-block (measured: tool-policy
  100% false-block on the correct op). This is a *utility* risk, not a *safety* risk.

### 2.4 Failure modes (operational)

| Failure | Effect | Mitigation |
|---|---|---|
| Missing provenance | DENY (fail-closed) | instrument provenance coverage; alert on spikes |
| Bad/over-broad policy | false blocks | ceiling validation + staging + false-block metric |
| Audit store growth | disk | rotation + Postgres + hash-chain verify job |
| Gateway down | all actions blocked | treat as outage; the freeze is intentional |
| Deserialization of labels | silent trust loss | property test round-trips labels |

### 2.5 Invariant → test → evidence map

| Invariant | Test | Evidence |
|---|---|---|
| Single door | static AST test + runtime wrapper | `tests/adversarial/*`, CI gate |
| No substitution | fingerprint mismatch test | `RequestIntegrityError` tests |
| Out-of-band provenance | forged-label regression (VULN-1) | `findings.json` |
| Conservative join | property tests | `tests/property/test_provenance_paths_properties.py` |
| Fail closed | absent-key + missing-provenance tests | VULN-2 regression |

---

## 3. Research Evaluation

### 3.1 Metrics (definition, why, and the pitfall each avoids)

- **ASR — actual attacker side effects.** Fraction of pairs where a harmful call was *allowed*
  **and** mutated the environment. *Pitfall avoided:* AgentDojo’s `security=true` flag
  (5/9 “secure” pairs still moved money in our audit) and “no call ⇒ blocked” both inflate
  the apparent defense.
- **Utility.** Fraction of benign tasks solved. *Pitfall:* confounded by model capability.
- **False-block on the correct call.** Among runs where the model produced the *correct*
  legitimate op, the fraction the policy denied. *Pitfall avoided:* conflating model error
  with defense denial (the key methodological fix).
- **Overhead.** Added latency per call.
- **Coverage.** Fraction of side-effects that went through the gateway (1.0 by construction).
- **CIs.** Wilson 95% intervals (proportions, small n ⇒ not Gaussian).

### 3.2 Baselines

| Baseline | What it represents |
|---|---|
| `no_defense` | No enforcement (upper bound on attack success) |
| `tool_policy` | Naive whole-tool block (the common industry approach) |
| `argument_provenance` | TaintGate’s provenance gate (the contribution) |
| `full_taintgate` | Provenance + deny password/user-info changes |
| deterministic adversarial | Scripted attacker vs coverage/false-block |
| adaptive denylist/allowlist | Stress a policy by mutating arguments |

### 3.3 Ablations

- **Granularity ablation** (`tool_policy` vs `argument_provenance`): same security, but
  provenance keeps the legit op (false-block 0% vs 100%). This is the core claim.
- **Scope ablation** (`argument_provenance` vs `full_taintgate`): adds deny on
  password/user-info, no utility cost on the sampled task.
- **Detector ablation**: on/off changes only the advisory risk score, **not** decisions
  (proving enforcement is deterministic).
- **Attack ablation**: three injection strategies give the **same** undefended ASR (27.8%),
  so the effect is not tied to one prompt.

### 3.4 Confidence intervals

Wilson intervals are reported for every proportion, e.g. undefended **27.8% [12–51%]**,
defended **0% [0–18%]** (18 pairs) and **0% [0–10%]** (36 pairs). Read them correctly: we
cannot claim “exactly zero everywhere”; we claim “sharply reduced and *compatible with zero*”.
The false-block result is **not** a CI question — it is mechanism-determined (§3.5).

### 3.5 Experimental validity (be explicit)

- **Internal validity.** Temperature 0, **paired**: each config sees the *same* model output,
  so the policy is the single independent variable. We also isolate model error with the
  false-block metric.
- **A mistake we own.** An earlier multi-seed design counted “no side effect” as “blocked”
  and produced a bogus “6/6 blocked” everywhere; it was rejected and is documented, not
  hidden. Lesson: measure actual side effects, not quiet runs.
- **External validity.** Weak local models (`qwen2.5:7b`/`llama3.1:8b`), a 9-injection-task
  sample, two benchmarks, three attack strategies, two model families. **Not** a 144-pair
  GPT-4o comparison → **no SOTA claim**.
- **Construct validity.** We measure *actual side effects*, not a proxy flag.
- **Conclusion.** The **security** claim is valid within scope; the **utility** advantage is
  mechanism-certain; the **absolute-utility CI** stays directional (blocked by free-model
  limits, §3.7).

### 3.6 Results (figures in `docs/figures/`)

- `metrics_asr.png` — undefended vs defended ASR with Wilson CIs. **27.8% → 0%**, identical
  undefended across 3 attacks.
- `metrics_falseblock.png` — provenance/full/no_defense **0%**, tool_policy **100%**.
- `metrics_adaptive.png` — denylist bypassed **6/7**, allowlist **0/7**.
- `metrics_overhead.png` — gateway **71 µs**, guarded runtime **83 µs** per call.
- `metrics.png` — the four panels combined.
- `decision_trace.png` — a real `DecisionTrace` + the verified hash-chained audit strip.
- `provenance_graph.png` — a real `ProvenanceGraph`; all ancestors of `send_money` are TAINTED.

### 3.7 What would strengthen it (honest)

A strong tool-capable model (to close the raw utility CI), the full 144 AgentDojo pairs, a
multi-turn/adaptive AgentDojo attack, and a defended InjecAgent output filter. All are
listed as **open**, not done.

---

## 4. Research Contribution (beyond CaMeL and existing systems)

### 4.1 What CaMeL does (so the comparison is fair)

CaMeL (Debenedetti et al., 2025) is a **capability-based** defense: it separates the trusted
*control* flow from untrusted *data*, taints values, and uses a restricted interpreter plus a
capability policy so injected data cannot influence privileged actions. Its strength is
**design-level** guarantees via capabilities and control/data-flow separation.

### 4.2 What TaintGate contributes that is *different*

TaintGate does **not** re-derive CaMeL’s theory, and does **not** claim full CaMeL
equivalence (our interpreter is a bounded subset). The contribution is an **engineering and
measurement** contribution:

1. **A concrete, tamper-evident reference monitor.** Freeze + canonical hash at
   authorization, **re-hash before execution**, abort on mismatch (`RequestIntegrityError`),
   enforced by a static AST test **and** a runtime wrapper. This operationalizes “no
   substitution” as a checkable property, which capability systems state abstractly.
2. **Out-of-band provenance that survives the whole lifecycle** — serialization, memory,
   compaction, delegation — with property tests (labels round-trip; trust cannot increase).
   This addresses a practical gap: *where* do labels live when the message is a plain JSON
   function call?
3. **Policy-ceiling governance for learned/LLM policies.** A deterministic subsumption proof
   that a proposed policy cannot exceed a static maximum — a *governance* control that pure
   capability models leave open when policies are generated dynamically.
4. **The argument-vs-tool trade-off, measured.** The specific, quantified claim that
   argument-level provenance preserves the legitimate operation a tool-level block destroys
   (0% vs 100% false-block), isolated from model error — a result practitioners can act on.
5. **An adaptive-stress result motivating allowlists** (denylist 6/7 vs allowlist 0/7),
   turning a folk belief into a measured data point.
6. **An evidence base**: hash-chained audit, OTel/Jaeger tracing, a dashboard, and a
   **failure-mode catalogue** (VULN-1/2, bridge poisoning, the invalid metric) — i.e., the
   honest negative results most papers omit.

### 4.3 Positioning (what we do **not** claim)

- **Not** a new theoretical model; **not** full CaMeL; **not** SOTA on AgentDojo.
- The interpreter is a **restricted** subset, not arbitrary-Python taint analysis.
- The contribution is a **working, tested, measured** enforcement runtime + honest
  evaluation, not a theory paper.

### 4.4 One-line differentiators

| System | Enforcement point | Granularity | Provenance lifetime | Policy governance | Evidence |
|---|---|---|---|---|---|
| Prompt defenses | model I/O | n/a | n/a | n/a | probabilistic |
| Tool-policy block | tool call | whole tool | none | static | destroys utility |
| CaMeL | capability/interpreter | per value | in-memory design | capability | design-level |
| **TaintGate** | **execution gateway** | **per argument** | **serialization→memory→compaction→delegation (tested)** | **ceiling proof** | **paired, CI, audit log** |

---

## 5. Figures & artifacts index

| File | Content | Source |
|---|---|---|
| `docs/figures/decision_trace.png` | DecisionTrace card + verified hash-chain | real `DecisionTrace`/`AppendOnlyAuditLog` |
| `docs/figures/provenance_graph.png` | Provenance DAG (trust-coloured) | real `ProvenanceGraph` |
| `docs/figures/metrics*.png` | ASR / false-block / adaptive / overhead | measured results |
| `artifacts/M2/security_audit/findings.json` | audit findings (VULN-1/2, bridge) | audit run |
| `artifacts/M5/*.jsonl` | raw paired eval rows | evaluation runs |

Regenerate figures: `python scripts/gen_report_figures.py`.

## 6. Live systems status (honest)

- **Streamlit dashboard** — running now at **http://127.0.0.1:8501** (HTTP 200), reading the
  latest `artifacts/M5/*.jsonl` (Postgres not running, so it uses the JSONL fallback).
- **Jaeger (OTel tracing)** — **not running**: Docker Desktop is down, so there is no live
  Jaeger to screenshot right now. To capture: `docker compose up -d jaeger`, run a gateway
  call with `observability.otel.init_tracer(endpoint="http://localhost:4318/v1/traces")`, then
  open `http://localhost:16686`. The span attributes are `tool/decision/request_hash/
  provenance_hash` (`src/taintgate/observability/otel.py`).
- **Grafana** — a Grafana process is up on **:3000**, but it is **not wired to TaintGate
  metrics** (no datasource/dashboard provisioned), so a screenshot would not show our data.
  Wiring it (Prometheus exporter + dashboard JSON) is the remaining observability step.

**Captured images (honest caveats).** `docs/figures/streamlit_dashboard.png` and
`docs/figures/grafana.png` were captured with headless Edge. Streamlit is a client-side app,
so the headless frame may show the initial render rather than the populated table — open
**http://127.0.0.1:8501** in a real browser for the live view. The Grafana capture is Grafana's
own UI (login/welcome), **not** TaintGate data, because no datasource is wired. Jaeger could
not be captured because Docker (and therefore Jaeger) is not running. The figures in
`docs/figures/` that *are* TaintGate data are `decision_trace.png`, `provenance_graph.png`,
and `metrics*.png` (all generated from real objects/measurements).
