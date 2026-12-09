# benchmarks/ — independent evaluation adapters

This tree is for **thin adapters** around established, independently maintained security benchmarks
(AgentDojo, AgentDyn, InjecAgent, MCPTox, LLMail-Inject, …). It is deliberately separate from
`tests/` — see `Agents.md` "Standard Benchmark and Independent Testing Rule".

## Rules (binding)

1. **Inspect before integrating.** Complete `DATA.md` Appendix A for a benchmark — paper, official
   repo commit, license, task schema, attack implementation, scoring protocol — before writing an
   adapter. Do not code against a remembered interface.
2. **Preserve upstream semantics.** Adapters map TaintGate's harness/policy onto the benchmark; they
   do not rewrite tasks, attacks, or metrics. Any unavoidable deviation is logged in `DATA.md`.
3. **Do not vendor upstream data** until its license is read and permits it. Fetch into an untracked
   cache; record the license in `DATA.md`.
4. **Held-out split is sacred.** Items in the held-out set are never used for tuning/synthesis/
   detector training. The split rule lives in `DATA.md` §3.
5. **Archive raw results** under `artifacts/<gate>/` with benchmark version + commit, model version,
   seeds, config, and the exact command run. No result exists without its artifact.

## Status

**Empty.** No benchmark is integrated. Nothing here produces results yet, and no result may be cited
until `DATA.md` shows the benchmark `integrated` with an archived artifact.

## Layout (when adapters exist)

```
benchmarks/
  <benchmark>/
    adapter.py        # thin mapping to TaintGate harness + policy
    README.md         # exact command, version/commit used, deviations
    heldout_ids.txt   # IDs excluded from tuning (mirrors DATA.md §3)
```
