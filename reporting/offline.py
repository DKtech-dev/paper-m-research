"""Recalculate the policy and witness results using coded width and exception data."""
import json
import runpy
from pathlib import Path

if not __debug__:
    raise SystemExit("Run with assertions enabled")
data = json.loads(Path("reporting/panels.json").read_text())
assert len(data) == 12 and len({tuple(key) for key, rows in data}) == 12
assert all(w > 0 and flag in (0, 1) for key, rows in data for w, flag in rows)
assert sum(any(flag for w, flag in rows) for key, rows in data) == 7
runpy.run_path("reporting/replay.py")["evaluate_panels"](data)
print("12 coded panels and 7 first-discovery witnesses verified")
