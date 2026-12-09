# TaintGate

A runtime and evaluation lab for tool-using AI agents: untrusted data is processed
under enforceable, auditable security policies, with honest measurement of how well
protection holds under attack.

The core guarantee is a **single enforcement door**: every side-effecting tool call
flows through `Gateway.authorize_and_execute`, which freezes and hashes the request,
makes a policy decision over genuine out-of-band provenance, and re-verifies before
execution (no argument substitution, no forged labels).

## Install & test

```bash
python -m pip install -e ".[test]"
python -m pytest -q
```

## Layout

```
src/taintgate/
  core/           canonical serialization + hashing
  provenance/     label lattice, Labeled values, path-addressed ProvenanceMap
  enforcement/    ★ the single side-effect gateway
  policy/         YAML policy loader + deterministic evaluator
  harness/        agent loop, registry, state, budgets, tracing
  isolation/      C-3 dual-model (tool-less untrusted-data reader)
  codemode/       C-9 RPC label-envelope codec + restricted runner
  mcp_gateway/    C-8 proxy (auth, permissions, description pinning)
  memory/         C-6 provenance-preserving memory + compaction
  multiagent/     C-7 delegation attenuation
  synthesis/      C-5 policy-ceiling validator
  detector/       C-10 deterministic advisory signal
  lab/            C-11 static + rule-based adaptive attackers
  observability/  C-12 hash-chained audit, provenance graph, approvals
```

## Status

See `ROADMAP.md` (status ledger), `REPORT.md` (summary + evaluation results),
`THREAT_MODEL.md` (attack surfaces + residual risks), and `DATA.md` (benchmark
inspection + evidence). Containerized sandbox, learned detector, model-driven
evaluation and cloud deployment are documented as blocked, not implemented.
