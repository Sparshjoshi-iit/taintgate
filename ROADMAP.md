# ROADMAP — status ledger

Status per item: `done` | `partial` | `not started`. **done** requires an archived trace in
`artifacts/<gate>/` linked here. No item is `done` on unit tests alone.

## Gates

| Gate | Scope | Status | Evidence trace |
|---|---|---|---|
| G0 | core + provenance + enforcement skeleton; CI; C1(JSON leg)/C2/C3 | partial | `artifacts/G0/c1_json_roundtrip.json` + `artifacts/G0/arg_binding.json` · all technical criteria met (Steps 1–3); **blocked on gate-checklist item 6 + sign-off**: no TaintGate git repo exists (root is `C:/Users/joshi`), so no component commits/trace-path commit messages yet |
| M1 (G1) | C-1 harness · C-2 provenance · C-4 policy · AgentDojo baseline | not started | — |
| M2 (G2) | C-3 isolation · C-9 sandbox · C-11 red-team | not started | — |
| M3 (G3) | C-5 synthesis · C-6 memory/compaction · C-7 multi-agent | not started | — |
| M4 (G4) | C-8 MCP gateway · C-10 detector · C-12 observability | not started | — |
| M5 (G5) | full evaluation · C-13 cloud · C-14 release | not started | — |

## Cross-cutting contracts

| ID | Contract | Status | Test ref |
|---|---|---|---|
| C1 | Label round-trip JSON→PG→memory→summary→delegation | partial (JSON leg done; PG/memory/summary/delegation gated to M3) | `tests/unit/test_labels.py::test_labeled_json_round_trip`, `tests/integration/test_c1_c3_integration.py`, `artifacts/G0/c1_json_roundtrip.json` |
| C2 | Single enforcement boundary (static + runtime) | DONE (gateway-level) | `tests/integration/test_single_boundary.py` (AST), `tests/adversarial/test_boundary_bypass.py` (runtime), `tests/unit/test_adapter.py`, `artifacts/G0/arg_binding.json` |
| C3 | Authorized args == executed args (hash; abort on mismatch) | DONE (gateway-level) | `tests/unit/test_tool_request.py`, `tests/integration/test_arg_binding.py`, `tests/integration/test_c1_c3_integration.py` (deep immutability), `tests/adversarial/test_boundary_bypass.py`, `artifacts/G0/arg_binding.json` |
| C4 | Synthesized policy ⊆ static ceiling | not started | — |
| C5 | Child caps ⊆ parent; child trust ≤ parent | not started | — |
| C6 | MCP description pinning blocks poisoning | not started | — |
| C7 | Blocked call traceable to provenance source | not started | — |
| C8 | Labels never raised by rewrite/compaction/re-serialization | partial (rewrite/parse legs done; compaction pending M3) | `tests/property/test_lattice_properties.py`, `tests/adversarial/test_label_laundering.py` |
| C9 | Code-mode RPC label envelope survives wire; fail-closed decode | not started | — |
