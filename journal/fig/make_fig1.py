#!/usr/bin/env python3
"""Figure 1: incoherent views by configuration and field. Values are read from fig1_data.json, which
journal/check_claims.py writes from the raw sandbox records (kernel 6.18); E0-E5 are identical on the
three kernels (checked there), E6 was measured on the 6.18 kernel only."""
import json, os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
D = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fig1_data.json")))
cols = ["E0", "E1", "E2", "E3", "E4", "E5", "E6*"]
rows = [  # (label, denominator, counts per config)
    ("user.uid after set*id", 2241, D["uid"]),
    ("group.gid after set*id", 2241, D["gid"]),
    ("cap_effective after set*id", 2241, D["capE"]),
    ("capabilities after unshare", 20, D["unshare"]),
    ("fd.name via dup2", 20, D["dup2"]),
    ("fd.name via dup", 20, D["dup"]),
    ("fd.name via fcntl(F_DUPFD)", 20, D["fcntl"]),
    ("fd.name via creat", 20, [x[0] for x in D["creat_memfd"]]),
    ("fd.name via memfd_create", 20, [x[1] for x in D["creat_memfd"]]),
]
ramp = ["#f4f8fd", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
cmap = LinearSegmentedColormap.from_list("blue", ramp)
frac = [[c / d for c in cs] for _, d, cs in rows]
fig, ax = plt.subplots(figsize=(3.6, 3.3), dpi=300)
ax.imshow(frac, cmap=cmap, vmin=0, vmax=1, aspect="auto")
for i, (_, d, cs) in enumerate(rows):
    for j, c in enumerate(cs):
        f = c / d
        ax.text(j, i, f"{c:,}" if d > 20 else f"{c}/20", ha="center", va="center", fontsize=5.2,
                color="#ffffff" if f > 0.55 else "#1a1a1a")
ax.set_xticks(range(len(cols)), cols, fontsize=6.5)
ax.set_yticks(range(len(rows)), [r[0] for r in rows], fontsize=6)
ax.xaxis.tick_top()
ax.tick_params(length=0)
for s in ax.spines.values():
    s.set_visible(False)
ax.set_xticks([x - 0.5 for x in range(1, len(cols))], minor=True)
ax.set_yticks([y - 0.5 for y in range(1, len(rows))], minor=True)
ax.grid(which="minor", color="#ffffff", linewidth=1.2)
ax.tick_params(which="minor", length=0)
fig.text(0.02, 0.01, "Cell: incoherent views (grid rows of 2,241; trial rows of 20). *E6, creat and memfd_create rows: one kernel.",
         fontsize=4.8, color="#444444")
fig.tight_layout(rect=(0, 0.03, 1, 1))
here = os.path.dirname(os.path.abspath(__file__))
fig.savefig(os.path.join(here, "fig1_config_matrix.pdf")); fig.savefig(os.path.join(here, "fig1_config_matrix.png"))
