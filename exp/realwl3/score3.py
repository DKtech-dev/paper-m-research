#!/usr/bin/env python3
"""PREREG-W3 scorer. Usage: python3 -I score3.py <run_dir> [programs...]
All configurations observed the same executions, so one strace per program serves every configuration.
Closes and opens are joined to each configuration's probe alerts by (tid, fd, k-th event of that fd in that
thread). Categories and normalization as in PREREG-W (exp/realwl/score_realwl.py). Model: fdsim3 (fdsim_v2 rules).
Also reported: two naive baselines for closes (A: always 'correct'; B: 'correct' iff the call that last bound the
descriptor number was captured) and the per-close pairing between E1 and E4."""
import json, os, re, sys
from collections import Counter, defaultdict
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H); sys.path.insert(0, os.path.join(H, "..", "realwl"))
import fdsim3 as fs
import score_realwl as _sr
from score_realwl import observed, norm_variants
PROGS = ["build", "git", "shell", "archive", "python", "text", "fileops", "perl", "edit", "makerec", "zip",
         "venv", "zipapp", "compileall", "gitlocal"]
CFGS = ["E1", "E3", "E4", "E8"]
BINDERS = fs.FD_CREATORS | fs.PAIR_CREATORS | {"dup", "dup2", "dup3"}


def load(path, rule):
    per = defaultdict(list)
    for ln in open(path, errors="replace"):
        if not ln.startswith("{") or ('"%s"' % rule) not in ln:
            continue
        o = json.loads(ln)["output_fields"]
        if o.get("evt.res") != "SUCCESS":
            continue
        per[(int(o["thread.tid"]), int(o["fd.num"]))].append((int(o["evt.time"]), o.get("fd.name"), int(o["proc.pid"])))
    for k in per:
        per[k].sort()
    return per


def baseline_b(trace, cap):
    """For each successful close: was the call that last bound this fd number (kernel side) captured?"""
    last, owner, pending, out = {}, {}, {}, []
    for tid, name, args, ret, deco in fs.parse(trace):
        if name == "@clone_start":
            pending[tid] = args; continue
        if tid not in owner:
            if pending:
                p = list(pending)[-1]; o = owner.get(p, p)
                owner[tid] = o if "CLONE_FILES" in pending[p] else tid
                if owner[tid] == tid: last[tid] = dict(last.get(o, {}))
            else:
                owner[tid] = tid; last[tid] = {}
        t = last.setdefault(owner[tid], {}); a = fs.split_args(args)
        if name == "close":
            if ret == 0:
                out.append(t.get(fs.fdnum(a[0]), True))
            continue
        if name in fs.CLONES:
            pending.pop(tid, None)
            if ret and ret > 0 and ret not in owner:
                if "CLONE_FILES" in args: owner[ret] = owner[tid]
                else: owner[ret] = ret; last[ret] = dict(t)
            continue
        if ret is None or ret < 0:
            continue
        if name in BINDERS or (name == "fcntl" and len(a) > 1 and a[1] in ("F_DUPFD", "F_DUPFD_CLOEXEC")):
            if name in fs.PAIR_CREATORS:
                for f in re.findall(r"(\d+)<", args.split("]")[0])[:2]: t[int(f)] = name in cap
            else:
                t[ret] = name in cap
    return out


def score(run, progs):
    caps = {c: set(json.load(open(os.path.join(H, "capture_%s.json" % c)))) for c in CFGS}
    res = {"drops": {}, "programs": {}}
    probes = {}
    for c in CFGS:
        d = os.path.join(run, c); dt = open(os.path.join(d, "drops.txt")).read()
        res["drops"][c] = sum(int(x) for x in re.findall(r"detected: (\d+)", dt)) if "detected" in dt else None
        probes[c] = (load(os.path.join(d, "falco.out"), "realwl close probe"), load(os.path.join(d, "falco.out"), "realwl open probe"))
    for p in progs:
        tr = os.path.join(run, p + ".strace"); pr = {}
        _sr.set_trace(tr)
        cats = {}
        for c in CFGS:
            ops = []; cl = fs.simulate(tr, caps[c], opens=ops); clA = fs.simulate(tr, caps[c], abstain=True)
            bb = baseline_b(tr, caps[c])
            cp, op = probes[c]; k = Counter(); conf = Counter(); miss = 0; cat = []; bA = bB = 0; abst = Counter()
            for idx, x in enumerate(cl):
                key = (x["tid"], x["fd"]); i = k[key]; k[key] += 1; lst = cp.get(key, [])
                if i >= len(lst): miss += 1; cat.append(None); continue
                _, name, pid = lst[i]
                if not fs.is_fs(x["truth"]) or x["pred"] == "pre": cat.append(None); continue
                obs = observed(name, pid, x["tid"], x["truth"].replace(" (deleted)", ""))
                conf[(x["pred"], obs)] += 1; cat.append(obs)
                bA += obs == "correct"; bB += obs == ("correct" if bb[idx] else "unknown")
                abst[clA[idx]["pred"]] += 1
            k2 = Counter(); oc = Counter(); omiss = 0
            for o in ops:
                key = (o["tid"], o["fd"]); i = k2[key]; k2[key] += 1; lst = op.get(key, [])
                if i >= len(lst): omiss += 1; continue
                if not fs.is_fs(o["truth"]) or o["pre_root"]: continue
                _, name, pid = lst[i]
                obs = "correct" if observed(name, pid, o["tid"], o["truth"].replace(" (deleted)", "")) == "correct" else "malformed"
                oc[(o["pred"], obs)] += 1
            n = sum(conf.values()); ag = sum(v for (a, b), v in conf.items() if a == b)
            pr[c] = {"closes_traced": len(cl), "close_missing": miss, "confirmatory": n, "agree": ag,
                     "obs": dict(Counter(b for (a, b), v in conf.items() for _ in range(v))),
                     "pred": dict(Counter(a for (a, b), v in conf.items() for _ in range(v))),
                     "confusion": {"%s->%s" % kk: v for kk, v in sorted(conf.items())},
                     "baseline_all_correct_agree": bA, "baseline_captured_binder_agree": bB,
                     "abstain_counterfactual": dict(abst),
                     "opens_missing": omiss, "open_confusion": {"%s->%s" % kk: v for kk, v in sorted(oc.items())}}
            cats[c] = cat
        pair = Counter((a, b) for a, b in zip(cats["E1"], cats["E4"]) if a is not None and b is not None)
        pr["pair_E1_E4"] = {"%s|%s" % kk: v for kk, v in sorted(pair.items())}
        res["programs"][p] = pr
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2:] or PROGS), indent=1))
