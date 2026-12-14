#!/usr/bin/env python3
"""Figure 2: share of closed filesystem descriptors that Falco misnamed (stale or unknown fd.name) on fifteen
ordinary programs (PREREG-W3: setup outside the trace, four configurations observing the same executions),
under repair (E3) and repair with the shipped default rules (E4). E1 and E8 misnamed none (not drawn).
Data: fig2_data.json, written by journal/check_claims.py from the raw records (run 1)."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
here = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(here, "fig2_data.json")))
W = D["workloads"]
order = sorted(range(len(W)), key=lambda i: (D["E4"][i][0] / D["E4"][i][1], D["E3"][i][0] / D["E3"][i][1]))
labels = [W[i] + (" \u2020" if i >= 11 else "") for i in order]
s3 = [100 * D["E3"][i][0] / D["E3"][i][1] for i in order]
s4 = [100 * D["E4"][i][0] / D["E4"][i][1] for i in order]
C3, C4, TXT, MUTED = "#257de0", "#f47230", "#191919", "#666666"
fig, ax = plt.subplots(figsize=(3.6, 3.9), dpi=300)
h = 0.36
y = range(len(W))
ax.barh([v + h / 2 + 0.02 for v in y], s3, height=h, color=C3, label="E3: repair")
ax.barh([v - h / 2 - 0.02 for v in y], s4, height=h, color=C4, label="E4: repair + default rules")
for v, i in zip(y, order):
    ax.text(s3[v] + 0.8, v + h / 2 + 0.02, "%d/%d" % tuple(D["E3"][i]), va="center", fontsize=4.6, color=TXT)
    ax.text(s4[v] + 0.8, v - h / 2 - 0.02, "%d/%d" % tuple(D["E4"][i]), va="center", fontsize=4.6, color=TXT)
ax.set_yticks(list(y), labels, fontsize=6, color=TXT)
ax.set_xlabel("Misnamed descriptors at close (%)", fontsize=6, color=TXT)
ax.tick_params(axis="x", labelsize=5.5, colors=MUTED, length=0)
ax.tick_params(axis="y", length=0)
ax.set_xlim(0, 52)
ax.grid(axis="x", color="#e6e6e6", linewidth=0.5); ax.set_axisbelow(True)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color("#cccccc")
ax.legend(fontsize=5.5, frameon=False, loc="lower right")
fig.text(0.01, 0.005, "E1 (default rules and base set) and E8 (E4 + fcntl, creat): 0 in every program.  \u2020 third-party code paths",
         fontsize=4.3, color=MUTED)
fig.tight_layout(rect=(0, 0.03, 1, 1))
fig.savefig(os.path.join(here, "fig2_realwl.pdf")); fig.savefig(os.path.join(here, "fig2_realwl.png"))
