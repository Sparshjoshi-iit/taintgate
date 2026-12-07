# TaintGate: a secure runtime and evaluation lab for AI agents

## Vision
An open-source platform that lets any tool-using agent work with untrusted data under enforceable security policies, and measures honestly how well that protection holds.

## Research questions
1. How does argument-level provenance compare with tool-level policy on utility and attack success?
2. Does protection survive context compaction, long-term memory and multi-agent handoffs?
3. How much do static benchmark results degrade under adaptive attacks?
4. Can least-privilege policies be proposed automatically from the trusted user task without weakening security?
5. What do the defenses cost in latency, tokens and blocked legitimate actions?

## System objectives
| # | Component | What to build | Acceptance test |
|---|---|---|---|
| 1 | Agent harness | Own loop, tool registry, state, budgets, retries, checkpoint, replay | A run replays from its trace with cached model calls |
| 2 | Provenance engine | Source, integrity and confidentiality labels on values and arguments; conservative propagation | Property tests show model rewriting cannot raise trust |
| 3 | Dual-model isolation | Planner sees trusted input; quarantined reader parses untrusted data into typed fields with no tools | Reader cannot invoke any tool |
| 4 | Policy engine | Declarative default-deny rules, scoped capabilities, human approval, explanations | Every side effect has a logged decision |
| 5 | Policy synthesis | LLM proposes task-scoped policy from the trusted request only; deterministic validator limits it | Synthesized policy never exceeds the static ceiling |
| 6 | Memory and compaction | Labels and approvals persist through summaries and long-term memory | Memory poisoning and compaction tests |
| 7 | Multi-agent | Labels and reduced privileges follow delegation | A child agent never has more authority than its parent |
| 8 | MCP gateway | Proxy, authentication, tool-description pinning, per-server permissions | Changed or poisoned descriptions are blocked in tests |
| 9 | Sandbox | Containers, no network by default, egress allowlist, no ambient secrets | Escape and exfiltration tests fail safely |
| 10 | Detector | Fine-tune a small open classifier as one extra signal, never the authority | Compared with and without it, with false positive rate |
| 11 | Red-team lab | Static and adaptive attackers with query budgets, benchmark only | Per-defense attack curves |
| 12 | Observability | OpenTelemetry traces, provenance graph, dashboard, approval queue | Any blocked call can be traced to its source |
| 13 | Cloud | API, workers, database, CI/CD, infrastructure as code, rate and spend limits, rollback | Clean deploy from a fresh clone |
| 14 | Release | Python package, docs, threat model, technical report, demo video | A stranger can reproduce one results table |

## Component choices
| Layer | Choice |
|---|---|
| Core | Python 3.12, Pydantic, FastAPI |
| Tool protocol | MCP (official Python SDK) for discovery and transport |
| Token-efficient execution | Code mode: the agent gets `search` and `execute` and writes short programs against typed tool APIs |
| Secure interpreter | Own restricted Python subset with per-value labels, informed by CaMeL |
| Cloudflare adapter | Optional baseline with `@cloudflare/codemode`, run locally with `wrangler dev` |
| Policy | Own declarative YAML rules, deterministic evaluator |
| Isolation | Rootless containers, gVisor if it works on the host, no network by default |
| Storage | PostgreSQL; append-only audit table |
| Observability | OpenTelemetry and Jaeger |
| UI | Streamlit first |
| Detector | Small open DeBERTa-class model, trained on a free notebook or institute GPU |
| Tests | pytest, Hypothesis |
| Delivery | Docker Compose (arm64 and amd64), GitHub Actions, Terraform, Caddy for TLS |
| Hosting | Oracle Cloud Always Free Ampere A1 |

## Code mode requirements
- Labels must survive loops, branches, string operations and data passed between tools inside a program.
- Every tool call from generated code passes through the policy engine.
- The Cloudflare baseline cannot see per-value flow from outside the program. Treat all later arguments as untrusted once a program has read untrusted data.
- Compare direct MCP tool calls, code mode with execution-level taint, and code mode with per-value labels: tokens, utility, attack success, false blocks and latency.

## Hosting constraints
- Design for 2 Arm OCPUs and 12 GB RAM. Check the current allowance in the Oracle console.
- The server runs the gateway, API, database, traces and UI. No model training and no large model serving.
- Everything must also run locally with Docker Compose, in case a free instance is unavailable.
- Never expose the database or sandbox publicly. Set a budget alert on any billed account.

## Free data and benchmarks
Verify each license and availability before use; record versions and commit hashes in DATA.md.
- AgentDojo: pip install agentdojo. 97 tasks and 629 security tests. Primary benchmark.
- AgentDyn: github.com/SaFo-Lab/AgentDyn. 60 open-ended tasks and 560 injection cases.
- InjecAgent: github.com/uiuc-kang-lab/InjecAgent. 1,054 cases.
- MCPTox: tool-poisoning benchmark. Locate the official release first.
- LLMail-Inject: attack submissions dataset. Locate the official release first.
- Own tests: synthetic compaction, memory and delegation cases, generated by script and hand checked.
Keep a held-out split. Never tune policies or train the detector on it. Deduplicate across sources.

## Models and compute
- One OpenAI-compatible adapter with caching, backoff, resume and a spend cap.
- Free API tiers (Groq, OpenRouter, Google AI Studio) for development. Check current limits in each console.
- Open-weight models on a free or institute GPU for large evaluations.
- Estimate total calls and tokens before any full run.

## Evaluation
- Metrics: benign utility, utility under attack, attack success rate, false blocks, approval burden, latency, tokens, cost.
- Baselines: no defense, prompt-based defense, injection detector, tool-level policy, argument-level policy, dual-model, full system. Reproduce published defenses where code is available.
- At least two model families, several seeds, confidence intervals, ablations and a failure taxonomy.

## Milestones
- M1: objectives 1, 2, 4 with a small AgentDojo baseline.
- M2: objectives 3, 9, 11.
- M3: objectives 5, 6, 7.
- M4: objectives 8, 10, 12.
- M5: full evaluation, objectives 13 and 14.

## Reading list
arXiv 2503.18813 (CaMeL), 2605.11039, 2610.01349, 2611.32194, 2606.26479, 2606.15057 (AutoDojo), 2602.03117 (AgentDyn), 2406.13352 (AgentDojo), 2611.36530 (kernel-layer defense).

## Rules for the coding agent
- Keep the full objective. Track every item in ROADMAP.md as done, partial or not started.
- Build in milestone order, test and commit each step, and keep HANDOFF.md current so any tool or model can continue.
- Never fabricate results, citations or completed features.
- Attack only local benchmarks and sandboxes.
- Check related work before claiming anything is new.
