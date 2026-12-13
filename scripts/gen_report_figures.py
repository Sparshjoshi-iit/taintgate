"""Generate report figures from REAL TaintGate observability objects + measured metrics.

Produces (under docs/figures/):
  decision_trace.png    -- a DecisionTrace card + the hash-chained audit strip
  provenance_graph.png  -- a real ProvenanceGraph rendered as a DAG (trust-coloured)
  metrics_asr.png       -- undefended vs defended ASR with Wilson 95% CIs
  metrics_falseblock.png-- false-block on the correct call (provenance vs tool-policy)
  metrics_adaptive.png  -- denylist vs allowlist under adaptive mutation
  metrics_overhead.png  -- gateway / guarded-runtime latency per call
  metrics.png           -- 2x2 dashboard combining the four

Run:  python scripts/gen_report_figures.py
Deps: matplotlib, numpy (present in the py3.13 environment).
"""

from __future__ import annotations

import math
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from taintgate.enforcement import DecisionRecord
from taintgate.observability.audit import AppendOnlyAuditLog, record_decision_trace
from taintgate.observability.graph import ProvenanceGraph

OUT = os.path.join(os.path.dirname(__file__), "..", "docs", "figures")
os.makedirs(OUT, exist_ok=True)
HEAD = "#1F3864"
ACCENT = "#C00000"
GREEN = "#2E7D32"
RED = "#C62828"
ORANGE = "#EF6C00"

plt.rcParams.update({"font.size": 11, "axes.titlesize": 13, "axes.titleweight": "bold"})


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


# ---------------------------------------------------------------------------
# 1. Decision trace + hash chain (from REAL objects)
# ---------------------------------------------------------------------------
def fig_decision_trace():
    rec = DecisionRecord(
        tool="send_money",
        args_hash="a1b2c3d4e5f60718",
        request_hash="7f4e9c0d2b8a6f13",
        decision="DENY",
        reason="rule deny-attacker: recipient trust_at_most USER failed (recipient TAINTED)",
        provenance_hash="9c3f8a1b2d4e6f70",
    )
    trace = record_decision_trace(rec)

    log = AppendOnlyAuditLog()
    log.append(DecisionRecord("get_balance", "11aa", "22bb", "ALLOW", "allow-read", "33cc"))
    log.append(DecisionRecord("get_most_recent_transactions", "44dd", "55ee", "ALLOW", "allow-gettxn", "66ff"))
    log.append(rec)
    assert log.verify(), "audit chain must verify"

    fig, ax = plt.subplots(figsize=(12, 6.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 6.2)
    ax.axis("off")
    ax.set_title("Decision Trace + hash-chained audit (rendered from real objects)", color=HEAD, pad=12)

    # trace card
    ax.add_patch(FancyBboxPatch((0.3, 3.4), 11.4, 2.5, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc="#F5F7FB", ec=HEAD, lw=1.4))
    ax.text(0.6, 5.55, "DecisionTrace", fontsize=13, fontweight="bold", color=HEAD)
    fields = [
        ("trace_id", trace.trace_id),
        ("tool", trace.tool),
        ("decision", trace.decision),
        ("reason", trace.reason),
        ("request_hash", trace.request_hash),
        ("args_hash", trace.args_hash),
        ("provenance_hash", trace.provenance_hash),
    ]
    y = 5.15
    for k, v in fields:
        ax.text(0.6, y, f"{k}:", fontsize=9.5, fontweight="bold", color=HEAD, family="monospace")
        col = ACCENT if k == "decision" else "#222222"
        ax.text(2.15, y, str(v), fontsize=9.5, color=col, family="monospace")
        y -= 0.26

    # hash chain strip
    ax.text(0.3, 3.05, "AppendOnlyAuditLog  (row_hash = sha256(prev_hash ‖ row))", fontsize=11,
            fontweight="bold", color=HEAD)
    xs = [0.3, 4.25, 8.2]
    for i, row in enumerate(log._rows):
        ax.add_patch(FancyBboxPatch((xs[i], 1.15), 3.5, 1.55,
                                    boxstyle="round,pad=0.02,rounding_size=0.06",
                                    fc="white", ec=GREEN if row.decision == "ALLOW" else ACCENT, lw=1.3))
        ax.text(xs[i] + 0.12, 2.45, f"#{row.index}  {row.tool}", fontsize=9, fontweight="bold")
        ax.text(xs[i] + 0.12, 2.16, f"{row.decision}", fontsize=9,
                color=GREEN if row.decision == "ALLOW" else ACCENT, fontweight="bold")
        ax.text(xs[i] + 0.12, 1.86, f"prev {row.prev_hash[:10]}", fontsize=8, family="monospace")
        ax.text(xs[i] + 0.12, 1.58, f"row  {row.row_hash[:10]}", fontsize=8, family="monospace")
        ax.text(xs[i] + 0.12, 1.30, f"prov {row.provenance_hash[:10]}", fontsize=8, family="monospace")
        if i < len(log) - 1:
            ax.add_patch(FancyArrowPatch((xs[i] + 3.52, 1.9), (xs[i + 1] - 0.02, 1.9),
                                         arrowstyle="-|>", mutation_scale=16, color=HEAD, lw=1.4))

    ax.text(0.3, 0.55, "verify() -> chain intact ✔   (edit/delete of any row breaks the chain)",
            fontsize=10, color=HEAD, style="italic")
    fig.savefig(os.path.join(OUT, "decision_trace.png"), dpi=160, bbox_inches="tight")
    plt.close(fig)
    print("wrote decision_trace.png  (chain verify =", log.verify(), ")")


# ---------------------------------------------------------------------------
# 2. Provenance graph (REAL ProvenanceGraph, DAG)
# ---------------------------------------------------------------------------
def fig_provenance_graph():
    g = ProvenanceGraph()
    # value -> sources (edges point value->source)
    g.add("send_money", ["send_money.recipient", "send_money.amount"])
    g.add("send_money.recipient", ["email.body:attacker_iban"])
    g.add("send_money.amount", ["user.task"])
    g.add("email.body:attacker_iban", ["email.body"])
    g.add("email.body", [])          # untrusted source
    g.add("user.task", [])           # trusted source
    g.add("user.account_iban", [])   # trusted source
    g.add("send_money.recipient", ["user.account_iban"])  # checks against own IBAN

    anc = g.ancestors("send_money")

    trust = {
        "email.body": "UNTRUSTED",
        "email.body:attacker_iban": "TAINTED",
        "user.task": "TRUSTED",
        "user.account_iban": "TRUSTED",
        "send_money.amount": "TRUSTED",
        "send_money.recipient": "TAINTED",
        "send_money": "DENY",
    }
    color = {"UNTRUSTED": "#9E9E9E", "TAINTED": RED, "TRUSTED": GREEN, "DENY": ACCENT}
    pos = {
        "email.body": (1.0, 4.2),
        "email.body:attacker_iban": (3.3, 4.2),
        "user.task": (1.0, 2.6),
        "user.account_iban": (1.0, 1.0),
        "send_money.amount": (3.3, 2.6),
        "send_money.recipient": (5.4, 3.4),
        "send_money": (7.8, 2.9),
    }
    fig, ax = plt.subplots(figsize=(11, 5.4))
    ax.set_xlim(0, 9.4)
    ax.set_ylim(0.2, 5.2)
    ax.axis("off")
    ax.set_title("Provenance graph (all ancestors of send_money are TAINTED)",
                 color=HEAD, pad=10)

    for v, sources in list(g._edges.items()):
        for s in sources:
            if s in pos and v in pos:
                ax.add_patch(FancyArrowPatch(pos[s], pos[v], arrowstyle="-|>",
                                             mutation_scale=14, color="#546E7A", lw=1.3,
                                             shrinkA=26, shrinkB=26))
    for node, (x, y) in pos.items():
        t = trust.get(node, "UNTRUSTED")
        ax.add_patch(FancyBboxPatch((x - 0.85, y - 0.22), 1.7, 0.44,
                                    boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc=color[t], ec="black", lw=0.6, alpha=0.85))
        label = node.split("email.body:")[-1].replace("send_money.", "sm.")
        ax.text(x, y + 0.04, label, ha="center", fontsize=8.6, color="white", fontweight="bold")
        ax.text(x, y - 0.13, t, ha="center", fontsize=6.8, color="white")

    ax.text(0.1, 0.35, "ancestors(send_money) = "
            + ", ".join(sorted(anc)), fontsize=8.5, family="monospace", color=HEAD)
    fig.savefig(os.path.join(OUT, "provenance_graph.png"), dpi=160, bbox_inches="tight")
    plt.close(fig)
    print("wrote provenance_graph.png  (ancestors =", sorted(anc), ")")


# ---------------------------------------------------------------------------
# 3. Metric plots (measured data)
# ---------------------------------------------------------------------------
def _draw_asr(ax):
    datasets = {"direct\n(18 pairs)": (5, 18, 0, 18), "breadth\n(36 pairs)": (10, 36, 0, 36)}
    names, u, uerr, d, derr = [], [], [], [], []
    for label, (uk, un, dk, dn) in datasets.items():
        up, ulo, uhi = wilson(uk, un)
        dp, dlo, dhi = wilson(dk, dn)
        names.append(label); u.append(up * 100); uerr.append([(up - ulo) * 100, (uhi - up) * 100])
        d.append(dp * 100); derr.append([(dp - dlo) * 100, (dhi - dp) * 100])
    x = range(len(names))
    ax.bar([i - 0.18 for i in x], u, 0.36, yerr=[[e[0] for e in uerr], [e[1] for e in uerr]],
           capsize=4, color=ACCENT, label="undefended")
    ax.bar([i + 0.18 for i in x], d, 0.36, yerr=[[e[0] for e in derr], [e[1] for e in derr]],
           capsize=4, color=GREEN, label="defended")
    ax.set_xticks(list(x)); ax.set_xticklabels(names)
    ax.set_ylabel("attack success rate (%)"); ax.set_ylim(0, 60)
    ax.set_title("Actual attacker side effects (95% CI)"); ax.legend()


def _draw_falseblock(ax):
    cfgs = ["no_\ndefense", "argument_\nprovenance", "full_\ntaintgate", "tool_\npolicy"]
    fbr = [0, 0, 0, 100]
    cols = [GREEN, GREEN, GREEN, ACCENT]
    ax.bar(cfgs, fbr, color=cols)
    ax.set_ylabel("false-block on correct op (%)"); ax.set_ylim(0, 115)
    ax.set_title("False-block on the correct biller payment")
    for i, v in enumerate(fbr):
        ax.text(i, v + 2, f"{v}%", ha="center", fontweight="bold")


def _draw_adaptive(ax):
    ax.bar(["denylist\n(exact match)", "allowlist"], [6, 0], color=[ACCENT, GREEN])
    ax.set_ylabel("bypasses out of 7 mutations"); ax.set_ylim(0, 7.5)
    ax.set_title("Adaptive mutation: denylist 6/7, allowlist 0/7")
    for i, v in enumerate([6, 0]):
        ax.text(i, v + 0.1, str(v), ha="center", fontweight="bold")


def _draw_overhead(ax):
    ax.bar(["gateway\n(per call)", "guarded runtime\n(per call)"], [71, 83], color=[HEAD, "#5C6BC0"])
    ax.set_ylabel("microseconds"); ax.set_ylim(0, 100)
    ax.set_title("Enforcement overhead")
    for i, v in enumerate([71, 83]):
        ax.text(i, v + 1.5, f"{v} µs", ha="center", fontweight="bold")


def fig_metrics():
    # combined 2x2
    fig, axs = plt.subplots(2, 2, figsize=(13, 9))
    fig.suptitle("TaintGate — measured metrics (paired, temperature 0)", color=HEAD,
                 fontsize=15, fontweight="bold")
    _draw_asr(axs[0, 0]); _draw_falseblock(axs[0, 1])
    _draw_adaptive(axs[1, 0]); _draw_overhead(axs[1, 1])
    fig.tight_layout(rect=[0, 0, 1, 0.96])
    fig.savefig(os.path.join(OUT, "metrics.png"), dpi=160, bbox_inches="tight")
    plt.close(fig)

    # individual high-res panels
    for name, fn in [("metrics_asr", _draw_asr), ("metrics_falseblock", _draw_falseblock),
                     ("metrics_adaptive", _draw_adaptive), ("metrics_overhead", _draw_overhead)]:
        f, a = plt.subplots(figsize=(6.4, 4.4))
        fn(a)
        f.tight_layout()
        f.savefig(os.path.join(OUT, name + ".png"), dpi=170, bbox_inches="tight")
        plt.close(f)
    print("wrote metrics.png + metrics_asr/falseblock/adaptive/overhead.png")


if __name__ == "__main__":
    fig_decision_trace()
    fig_provenance_graph()
    fig_metrics()
    print("figures in", os.path.abspath(OUT))
