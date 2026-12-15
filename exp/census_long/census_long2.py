#!/usr/bin/env python3
"""Corrected (helper-following) longitudinal variant. Earlier census.py/census_long.py followed only helpers
named parse_*/set_evt_thread_*/update_*, which missed add_pipe and similar; an in-project AI review found this.
Longitudinal variant of exp/config/census.py (configurations given on the command line; otherwise identical).
Capture-dependence census (paper M, 2026-12-14).
Joins (1) libsinsp 0.26.1 parser dispatch (case PPME_* -> handler), (2) whether each handler WRITES
reconstructed thread/fd state (static pattern scan of the handler body; reviewed manually for the
credential/namespace rows), (3) event flags from driver/event_table.c, and (4) Falco 0.45.2's own
final selected syscall set per configuration (from `--dry-run` debug logs).
Output: for each state-writing handler, the configurations under which its events are NOT captured,
i.e. under which the state it maintains is reconstructed from an incomplete event stream.
Usage: python3 -I census.py <libs_root> <config_dir>"""
import json
import re
import sys
from pathlib import Path

LIBS = Path(sys.argv[1])
CFG = Path(sys.argv[2])
CONFIGS = sys.argv[3].split(",") if len(sys.argv) > 3 else ["def", "rep", "rep_def"]

src = (LIBS / "userspace/libsinsp/parsers.cpp").read_text()
lines = src.splitlines()

# --- 1. dispatch: case labels until a handler call
start = next(i for i, l in enumerate(lines) if "void sinsp_parser::process_event(" in l)
end = next(i for i in range(start, len(lines)) if lines[i].strip().startswith("default:"))
case_map = {}
pending = []
for l in lines[start:end]:
    for m in re.finditer(r"case (PPME_\w+):", l):
        pending.append(m.group(1))
    m = re.search(r"\b(parse_\w+|store_event)\(", l)
    if m and pending:
        for c in pending:
            case_map.setdefault(c, m.group(1))
    if re.search(r"\bbreak;", l):
        pending = []

# --- 2. handler bodies and state writes
bodies = {}
for m in re.finditer(r"\n\w[\w:<>\s\*&]*sinsp_parser::(\w+)\([^)]*\)[^{;]*\{", src):
    name = m.group(1)
    i = m.end()
    depth = 1
    j = i
    while depth and j < len(src):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
        j += 1
    bodies[name] = src[i:j]
WRITE_PAT = re.compile(r"(->|\.)m_(uid|gid|loginuid|cap_\w+|cwd|root|sid|vpgid|pgid|flags|fdlimit|exe\w*|comm|args|env|"
                       r"clone_ts|exepath|tty|vpid|vtid|pid|ptid|lastexec_ts)\s*=|set_cwd|add_fd|remove_fd|"
                       r"set_user|set_group|set_evt_thread_user|set_evt_thread_group|m_fdtable|update_cwd|"
                       r"set_args|set_env|set_cgroups|m_cap_")


def writes(h, seen=None):
    seen = seen or set()
    if h in seen or h not in bodies:
        return set()
    seen.add(h)
    b = bodies[h]
    found = set(m.group(0) for m in WRITE_PAT.finditer(b))
    # follow one level of sinsp_parser:: helper calls
    for c in re.findall(r"\b(\w+)\(", b):   # corrected: follow every sinsp_parser method called (e.g. add_pipe, add_socket)
        if c != h and c in bodies:
            found |= writes(c, seen)
    return found


# --- 3. event table: names and flags
et = (LIBS / "driver/event_table.c").read_text()
evinfo = {}
for m in re.finditer(r"\[(PPME_\w+)\]\s*=\s*\{\s*\"(\w+)\"\s*,\s*([^,]+),\s*([^,]+),", et):
    evinfo[m.group(1)] = dict(name=m.group(2), cat=m.group(3).strip(), flags=m.group(4).strip())

# --- 4. selected syscall sets per configuration
sel = {}
for c in CONFIGS:
    p = CFG / f"dry_{c}.log"
    if not p.exists():
        sel[c] = set(); continue
    log = p.read_text()
    m = re.search(r"syscalls selected in total \(final set\): (.*)", log)
    sel[c] = set(x.strip() for x in m.group(1).split(","))

rows = []
for case, h in sorted(case_map.items()):
    if h == "store_event" or not case.endswith("_X") and not case.endswith("_E"):
        continue
    info = evinfo.get(case)
    if not info:
        continue
    w = sorted(writes(h))
    if not w:
        continue
    sc = info["name"]
    is_syscall = "EC_SYSCALL" in info["cat"]
    rows.append(dict(event=case, syscall=sc, handler=h, syscall_event=is_syscall,
                     modifies_state="EF_MODIFIES_STATE" in info["flags"],
                     old_version="EF_OLD_VERSION" in info["flags"],
                     writes=w,
                     captured={c: (sc in sel[c]) for c in CONFIGS}))

live = [r for r in rows if r["syscall_event"] and not r["old_version"]]
sensitive = [r for r in live if not all(r["captured"].values())]
out = dict(configs={c: len(sel[c]) for c in CONFIGS}, n_dispatch_cases=len(case_map),
           n_state_writing_live_syscall_events=len(live),
           not_captured_by_config={c: sorted({r["syscall"] for r in live if not r["captured"][c]}) for c in CONFIGS},
           rows=sensitive)
print(json.dumps(out, indent=1))
