#!/usr/bin/env python3
"""Figure 2 (PREREG-W4, stdio = regular file): misnamed file descriptors per program under E4 (repair with the
shipped default rules), split by kernel origin: created by the program itself, or copies of the inherited
standard streams. E1 misnamed none of any kind. Pipes are summarised in the caption (E4 lost all of them).
Data: fig2_data.json, written by journal/check_claims.py from the raw records."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
here = os.path.dirname(os.path.abspath(__file__))
D = json.load(open(os.path.join(here, "fig2_data.json")))
W = D["workloads"]; prog = D["program"]; stdio = D["stdio"]; files = D["files"]
order = sorted(range(len(W)), key=lambda i: (prog[i] + stdio[i], prog[i]))
C1, C2, TXT, MUTED = "#257de0", "#f47230", "#191919", "#666666"
fig, ax = plt.subplots(figsize=(3.6, 3.6), dpi=300)
y = list(range(len(W)))
a = [prog[i] for i in order]; b = [stdio[i] for i in order]
ax.barh(y, a, height=0.62, color=C1, label="created by the program")
ax.barh(y, b, left=a, height=0.62, color=C2, label="copies of inherited stdio")
for v, i in zip(y, order):
    t = prog[i] + stdio[i]
    ax.text(t + 0.8, v, "%d of %d files" % (t, files[i]) if t else "0 of %d" % files[i], va="center", fontsize=4.8, color=TXT)
ax.set_yticks(y, [W[i] + (" †" if i >= 11 else "") for i in order], fontsize=6, color=TXT)
ax.set_xlabel("Misnamed file descriptors under E4 (count)", fontsize=6, color=TXT)
ax.tick_params(axis="x", labelsize=5.5, colors=MUTED, length=0); ax.tick_params(axis="y", length=0)
ax.set_xlim(0, 80); ax.grid(axis="x", color="#e6e6e6", linewidth=0.5); ax.set_axisbelow(True)
for s in ("top", "right", "left"): ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color("#cccccc")
ax.legend(fontsize=5.5, frameon=False, loc="lower right")
fig.text(0.01, 0.005, "E1: 0 of any kind.  E4 also lost all %d pipe descriptors.  † third-party code paths" % sum(D["pipes"]), fontsize=4.5, color=MUTED)
fig.tight_layout(rect=(0, 0.03, 1, 1))
fig.savefig(os.path.join(here, "fig2_realwl.pdf")); fig.savefig(os.path.join(here, "fig2_realwl.png"))
