# HANDOFF — TaintGate

State for any tool/model continuing this work. Source of truth: `plan.md` + `ROADMAP.md`.

## Current position

Executing strictly sequentially. **G0 complete (DONE).** Steps 1–4 done. TaintGate now has its own
git repository (branch `main`) with 4 focused commits, each carrying trace paths. Full suite: 93
passed. Both G0 evidence artifacts regenerate deterministically from real execution. The prior
blocker (no repo; untracked inside the home repo `C:/Users/joshi`) is resolved: an independent repo
was initialized **inside TaintGate only**, parent repo untouched.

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
  src/taintgate/{core,provenance,enforcement,policy}/
  tests/{unit,property,integration,adversarial}/
  scripts/{gen_g0_evidence.py,gen_g0_step2_evidence.py}
  artifacts/G0/{c1_json_roundtrip.json,arg_binding.json,.gitkeep}
```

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

## Exact next single step

G0 is complete. M1 begins (per `plan.md`, NOT started yet): **C-1 agent harness** (own loop, tool
registry, state, budgets, retries, checkpoint, replay) + **C-4 policy engine** (declarative YAML,
default-deny, scopes, approvals, explanations) + a small AgentDojo baseline. Do NOT start C4/C-5 in
the same step as C-1; follow milestone order in `plan.md` §6.
