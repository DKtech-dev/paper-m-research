"""Descriptive (not pre-registered) attribution of non-correct closes: for each close predicted 'stale' or
'unknown' by fdsim_v2, report the syscall that last bound that fd number in the kernel (from the trace,
whether or not the configuration captured it), and whether a malformed dirfd name is involved.
Usage: python3 -I attribute.py <run_dir> <config> <workload...>"""
import json, sys, os
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fdsim_v2 as fs

BINDERS = fs.FD_CREATORS | fs.PAIR_CREATORS | {"dup", "dup2", "dup3"}


def attribute(trace, cap):
    closes = fs.simulate(trace, cap)
    # kernel-side last binder per (tid-table approximated by tid lineage): track per tid with fork copies
    last, owner = {}, {}
    out = []
    ci = 0
    pending = {}
    for tid, name, args, ret, deco in fs.parse(trace):
        if name == "@clone_start":
            pending[tid] = args; continue
        if tid not in owner:
            if pending:
                p = list(pending)[-1]; owner[tid] = owner.get(p, p) if "CLONE_FILES" in pending[p] else tid
                if owner[tid] == tid: last[tid] = dict(last.get(owner.get(p, p), {}))
            else:
                owner[tid] = tid; last[tid] = {}
        t = last.setdefault(owner[tid], {})
        a = fs.split_args(args)
        if name == "close":
            if ret == 0:
                c = closes[ci]; ci += 1
                if fs.is_fs(c["truth"]) and c["pred"] in ("stale", "unknown"):
                    b = t.get(fs.fdnum(a[0]), ("inherited", True))
                    why = "%s%s" % (b[0], "" if b[1] else " (uncaptured)")
                    if c["engine_obj"] and str(c["engine_obj"]).startswith("MALFORMED:"):
                        why = "openat relative to unknown dirfd"
                    out.append((c["pred"], why))
            continue
        if name in fs.CLONES:
            pending.pop(tid, None)
            if ret and ret > 0 and ret not in owner:
                if "CLONE_FILES" in args:
                    owner[ret] = owner[tid]
                else:
                    owner[ret] = ret; last[ret] = dict(t)
            continue
        if ret is None or ret < 0:
            continue
        if name in BINDERS or (name == "fcntl" and len(a) > 1 and a[1] in ("F_DUPFD", "F_DUPFD_CLOEXEC")):
            label = name if name != "fcntl" else "fcntl(%s)" % a[1]
            if name in fs.PAIR_CREATORS:
                import re
                for f in re.findall(r"(\d+)<", args.split("]")[0])[:2]:
                    t[int(f)] = (label, name in cap)
            else:
                t[ret] = (label, name in cap)
    return Counter(out)


if __name__ == "__main__":
    run, cfg = sys.argv[1], sys.argv[2]
    cap = set(json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture_%s.json" % cfg))))
    tot = Counter()
    for w in sys.argv[3:]:
        tot += attribute(os.path.join(run, cfg, w + ".strace"), cap)
    for k, v in tot.most_common():
        print(v, *k)
