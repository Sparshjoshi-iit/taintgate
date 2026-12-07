# HANDOFF — TaintGate

State for any tool/model continuing this work. Source of truth: `plan.md` + `ROADMAP.md`.

## Current position

Executing strictly sequentially. **G0 Steps 1, 2, and 3 complete.** All G0 *technical* acceptance
criteria are met and evidenced. G0 remains **`partial`** — NOT marked complete — blocked on
gate-checklist item 6 (per-component commits with trace paths) because **TaintGate has no git
repository**: the enclosing repo root is `C:/Users/joshi` (home) and TaintGate is untracked there.
Human sign-off also pending.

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
- **No TaintGate git repository** (root is `C:/Users/joshi`). Gate-checklist item 6 (per-component
  commit with trace-path message) is therefore unsatisfiable until a repo is initialized.
- CI is defined (`.github/workflows/ci.yml`) and validated locally, but has not yet run on GitHub
  (no repo/remote). Local equivalent (install + pytest + evidence regen) passes.

## Exact next single step

To close G0 (human action required first): `git init` **inside** `TaintGate/` (currently nested in the
home repo) — or move it to its own repo — then commit per component with the trace path in each
message and get sign-off. After that, G0 can flip to `done` and M1 begins (C-1 harness + C-4 policy
engine + small AgentDojo baseline).
