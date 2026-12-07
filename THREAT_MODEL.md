# THREAT_MODEL — TaintGate

Living document. Scope of this version: **G0 (foundation slice)** — canonical labels, canonical
serialization/hashing, and the enforcement gateway (C2/C3). Components not built yet are marked
`not started` and are NOT claimed secure.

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
| Label laundering / trust-raising by rewriting | partially mitigated (C8 partial) | join-only propagation; compaction leg future |
| Label stripping across serialization | partially mitigated (C1 JSON leg) | fail-closed decode → TAINTED |
| Malicious/compromised model provider output | not addressed | provider output treated as untrusted input; no pinning yet |
| MCP server / tool-description poisoning | not started (C-8) | |
| Sandbox escape / exfiltration | not started (C-9) | |
| Memory poisoning / context-compaction laundering | not started (C-6) | |
| Delegation privilege escalation | not started (C-7) | |
| Audit log tampering | not started (C-12) | append-only design in plan §2, unimplemented |
| Supply-chain / dependency compromise | partial | pinned deps via lockfile TBD; no advisory scan in CI yet |

## 4. Security invariants (G0) and where they are enforced

| Inv. | Statement | Enforcement | Evidence |
|---|---|---|---|
| C2 | Only the gateway reaches a tool/MCP/sandbox execute. | static AST test + runtime `BoundaryViolation` | `tests/integration/test_single_boundary.py`, `tests/adversarial/test_boundary_bypass.py`, `artifacts/G0/arg_binding.json` |
| C3 | Authorized args == executed args; no mutation/substitution. | frozen `ToolRequest`, `args_hash` re-check, `request_hash` bind, one-time ticket | same as above + `tests/unit/test_tool_request.py`, `tests/integration/test_arg_binding.py` |
| C1 (part) | Labels survive JSON serialization. | `Labeled` inside canonical form; strict + fail-closed decoders | `artifacts/G0/c1_json_roundtrip.json` |
| C8 (part) | Rewriting/parsing never raises trust. | join-only propagation; Hypothesis properties | `tests/property/test_lattice_properties.py` |
| — | Deep immutability of `ToolRequest` args | snapshot-to-string at build; `args()` returns fresh parse | `tests/integration/test_c1_c3_integration.py` |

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

## 7. Out of scope for G0 (must not be claimed)

Dual-model isolation (C-3), policy engine/synthesis (C-4/C-5), memory & compaction (C-6), multi-agent
delegation (C-7), MCP gateway (C-8), sandbox (C-9), detector (C-10), red-team lab (C-11),
observability/audit persistence (C-12), cloud/release (C-13/C-14). These are `not started`.

## 8. Maintenance

Every new component must add: assets/boundaries it touches, its attack surface, its invariants, and
its residual risks here, with links to tests. An invariant with no test is marked `partial`.
