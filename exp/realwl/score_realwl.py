#!/usr/bin/env python3
"""PREREG-W scorer. Usage: python3 -I score_realwl.py <run_dir> <config> [workloads...]
For each workload: simulate the run's own strace trace under the configuration's capture set (fdsim.py),
join every successful close to Falco's probe alert by (tid, fd, k-th close of that fd in that thread), and
compare predicted and observed categories of fd.name: correct / stale / unknown.
Observed category (normalization fixed before any workload run):
  unknown  if fd.name is '', '<NA>' or missing;
  correct  if, after replacing /proc/self and /proc/thread-self by the process's own /proc/<pid>[/task/<tid>],
           the name equals the kernel path, or equals it after resolving symlinks in its directory part,
           or after resolving the whole path;
  stale    otherwise.
Confirmatory set: closes whose kernel object is a filesystem path (starts with '/', not '/memfd:') and whose
predicted category is not 'pre' (bookkeeping of the launcher before the workload starts).
Validity: Falco reports 0 drops; every successful strace close is joined to exactly one probe alert."""
import json, os, re, sys
from collections import Counter, defaultdict
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
import fdsim
if os.environ.get("FDSIM") == "v2":
    import fdsim_v2 as fdsim
WORKLOADS = ["build", "git", "shell", "archive", "python", "text"]


_AMAP = {}          # requested absolute path -> kernel-resolved path, from the trace being scored (set by set_trace)
FALLBACK = [0]      # number of matches that needed live realpath resolution (filesystem-state dependent)
FALLBACK_DIRS = set()  # top two path components of names matched through the fallback


def set_trace(trace):
    """Build a run-time path map from the trace: every successful open records the requested path (made
    absolute with the decorated dirfd or cwd) and the kernel's resolved path. Matching through this map does
    not depend on the filesystem's state at scoring time."""
    import re as _re
    _AMAP.clear()
    pat = _re.compile(r'(?:open|openat|openat2|creat)\((?:(AT_FDCWD|\d+)<([^>]*)>, )?"([^"]*)".*\) = \d+<([^>]*)>')
    for ln in open(trace, errors="replace"):
        m = pat.search(ln)
        if not m:
            continue
        base, req, res = m.group(2), m.group(3), m.group(4)
        full = req if req.startswith("/") else (os.path.join(base, req) if base else None)
        if full:
            _AMAP[os.path.normpath(full)] = res


def norm_variants(name, pid, tid):
    n = name
    if n.startswith("/proc/self/") or n == "/proc/self":
        n = "/proc/%d" % pid + n[len("/proc/self"):]
    elif n.startswith("/proc/thread-self"):
        n = "/proc/%d/task/%d" % (pid, tid) + n[len("/proc/thread-self"):]
    out = {n}
    if os.path.normpath(n) in _AMAP:
        out.add(_AMAP[os.path.normpath(n)])
        return out
    d, b = os.path.split(n)
    try:
        out.add(os.path.join(os.path.realpath(d), b))
    except Exception:
        pass
    try:
        out.add(os.path.realpath(n))
    except Exception:
        pass
    return out


def observed(name, pid, tid, truth):
    if name in (None, "", "<NA>"):
        return "unknown"
    v = norm_variants(name, pid, tid)
    if truth in v and truth != name and os.path.normpath(name) not in _AMAP:
        FALLBACK[0] += 1
        FALLBACK_DIRS.add("/".join(name.split("/")[:3]))
    return "correct" if truth in v else "stale"


def load_probes(path):
    per = defaultdict(list)
    drops = None
    for ln in open(path, errors="replace"):
        if not ln.startswith("{") or '"realwl close probe"' not in ln:
            continue
        o = json.loads(ln)["output_fields"]
        if o.get("evt.res") != "SUCCESS":
            continue
        per[(int(o["thread.tid"]), int(o["fd.num"]))].append((int(o["evt.time"]), o.get("fd.name"), int(o["proc.pid"])))
    for k in per:
        per[k].sort()
    return per


def score(run, cfg, workloads):
    cap = set(json.load(open(os.path.join(H, "capture_%s.json" % cfg))))
    d = os.path.join(run, cfg)
    probes = load_probes(os.path.join(d, "falco.out"))
    dt = open(os.path.join(d, "drops.txt")).read()
    drops = sum(int(x) for x in re.findall(r"detected: (\d+)", dt)) if "detected" in dt else None
    res = {"drops": drops, "workloads": {}}
    used = Counter()
    for w in workloads:
        set_trace(os.path.join(d, w + ".strace"))
        closes = fdsim.simulate(os.path.join(d, w + ".strace"), cap)
        k = Counter(); joined = missing = 0
        agree = Counter(); conf = Counter(); exact_stale = 0
        for c in closes:
            key = (c["tid"], c["fd"]); i = k[key]; k[key] += 1
            lst = probes.get(key, [])
            if i >= len(lst):
                missing += 1; continue
            joined += 1; used[key] += 1
            _, name, pid = lst[i]
            if not fdsim.is_fs(c["truth"]) or c["pred"] == "pre":
                continue
            truth = c["truth"].replace(" (deleted)", "")
            obs = observed(name, pid, c["tid"], truth)
            conf[(c["pred"], obs)] += 1
            if c["pred"] == "stale" and obs == "stale" and c["engine_obj"] and \
                    c["engine_obj"].replace(" (deleted)", "") in norm_variants(name, pid, c["tid"]):
                exact_stale += 1
        n = sum(conf.values()); ag = sum(v for (p, o), v in conf.items() if p == o)
        res["workloads"][w] = {
            "strace_closes": len(closes), "joined": joined, "missing": missing,
            "confirmatory": n, "agree": ag, "agree_rate": round(ag / n, 4) if n else None,
            "pred": dict(Counter(p for (p, o), v in conf.items() for _ in range(v))),
            "obs": dict(Counter(o for (p, o), v in conf.items() for _ in range(v))),
            "confusion": {"%s->%s" % kk: v for kk, v in sorted(conf.items())},
            "stale_name_exact": exact_stale}
    res["extra_probes"] = sum(len(v) for v in probes.values()) - sum(used.values())
    return res


if __name__ == "__main__":
    run, cfg = sys.argv[1], sys.argv[2]
    print(json.dumps(score(run, cfg, sys.argv[3:] or WORKLOADS), indent=1))
