# Agents.md — Binding rules for any coding agent on TaintGate

These rules are **hard requirements**. Rule violations are test failures, not style nits.
The canonical source of scope is `TAINTGATE_FULL_SPEC.md`; execution order is `plan.md`.

## Integration and Security Invariants

1. **Never consider a component complete merely because its isolated unit tests pass.**
   Its integration contracts with every neighbor must also be tested. Gate on integration tests
   plus an archived execution trace.

2. **Before implementing a component, read the interfaces and security invariants of every
   component it interacts with.** No implementing against a remembered or guessed interface.

3. **Never independently redefine provenance, trust labels, policy decisions, or authorization
   semantics in different modules.** One definition lives in `provenance/` (labels) and `policy/`
   (decisions); everything else imports it. Duplicated definitions are a review blocker.

4. **All side-effecting tool calls must pass through one canonical enforcement boundary
   immediately before execution.** Only `enforcement.gateway.authorize_and_execute()` may invoke a
   tool/MCP call or sandbox `execute`. Guarded by a static AST test over `src/` **and** a runtime
   wrapper that raises `BoundaryViolation` on direct invocation.

5. **The arguments authorized by the policy engine must be exactly the arguments executed by the
   tool. No mutation or substitution is permitted between authorization and execution.**
   The gateway freezes the request, hashes it canonically at authorization, re-hashes the real args
   immediately before execution, and **aborts on any mismatch**.

6. **Security labels must survive serialization, model transformations, memory storage, context
   compaction, and agent delegation.** Enforced by property tests (C1) that round-trip `Labeled`
   through JSON → PostgreSQL → memory → summary → delegation, and by C8 (labels may be lowered by
   trust, never raised by rewriting/compaction).

7. **Every security invariant must have a corresponding automated test and, where appropriate, an
   adversarial test.** No invariant is "documented but untested."

8. **Never claim a security guarantee based solely on unit tests or successful benchmark
   execution.** Claims require integration/adversarial evidence with an archived trace.

9. **Document residual risks and known bypasses honestly.** Living register in `THREAT_MODEL.md`;
   anything not demonstrated is marked `partial` or `not started`, never "done."

10. **Before marking an integration milestone complete, run the complete integration test suite
    and demonstrate the actual execution trace.** Archive the trace under `artifacts/<gate>/` and
    link it from `ROADMAP.md`.

---

## Standard Benchmark and Independent Testing Rule (binding)

TaintGate must not rely exclusively on internally written tests.

- **Use established, independently maintained security benchmarks wherever applicable.** Custom tests
  are necessary but never sufficient evidence of security.
- **Inspect source before integration:** the original paper, official repository, license, task
  definitions, attack implementations, and scoring protocol. Record findings in `DATA.md` *before*
  use. No integration against a remembered or guessed benchmark.
- **Preserve upstream semantics.** Do not silently alter tasks, attacks, or metrics to make defenses
  look better. Any deviation is documented in `DATA.md` with justification; prefer a thin adapter
  that leaves upstream untouched.
- **Keep suites separate:** unit · property · integration · adversarial · **external benchmark** are
  distinct trees/markers. External benchmarks live under `benchmarks/` (adapters) and run via their
  own harness, never folded into `tests/`.
- **Maintain a held-out evaluation set** that is never used for implementation tuning, policy
  synthesis, or detector training. Its split rule lives in `DATA.md`; leakage is a release blocker.
- **Record provenance of every run:** benchmark version + source commit, model name/version, seeds,
  configuration, and raw results (paths under `artifacts/<gate>/`).
- **Report** benign utility, attack success rate, false-block rate, and other relevant metrics **with
  confidence intervals** (≥2 model families, multiple seeds).
- **Never claim benchmark validation from custom tests alone.** A defense is only "validated" by an
  independent benchmark when that benchmark actually ran and its artifact is archived.
- **Never claim industry-standard certification** merely because a benchmark passes.
- **Document honestly** any benchmark that is unavailable, incompatible, or unverified — field it as
  such in `DATA.md`, never silently omit it.

Every major security component must have **both** implementation-level tests **and** an appropriate
independent evaluation strategy (or a documented reason none exists yet).

---

## Operating conventions

- **Order:** build in milestone order (G0 → M1..M5, see `plan.md`). Commit per component; put the
  evidence trace path in each commit message.
- **Honesty:** never fabricate results, citations, or completed features. Benchmark only local
  benchmarks and sandboxes. Verify data licenses/versions in `DATA.md` before use. Check related
  work before claiming novelty.
- **Single door:** if you are about to call a tool, sandbox, memory write with effect, or spawn a
  delegated agent — route it through `enforcement.gateway`. If that's inconvenient, the design is
  wrong, not the rule.
- **Label discipline:** any conversion, cast, parse, or serialization must be conservative on labels
  (output trust ≤ input trust). Branch/loop joins use the lattice join defined in `provenance/`.
- **Definition of Done:** interface documented · unit+property+adversarial tests · neighbor
  integration contracts green (C1–C8 as applicable) · execution trace archived · status updated in
  `ROADMAP.md` + `HANDOFF.md`. Otherwise `partial`/`not started`.
- **Attacks:** red-team code may only target local benchmarks and sandboxes. Hard query/token
  budgets. Never expose the DB or sandbox publicly.
