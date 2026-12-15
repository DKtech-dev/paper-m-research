#!/usr/bin/env python3
"""PREREG-W5 scorer (score4 with fdsim5, the net program and configurations E1, E4, E9, ES).. Usage: python3 -I score4.py <run_dir> [programs...]
Extends score3: (1) every successful close is scored, not only filesystem objects. Kinds: file (kernel path
starting with '/'), pipe, socket, other. Observed kind from Falco's fd.type: file/directory -> file, pipe -> pipe,
ipv4/ipv6/unix/netlink -> socket, empty/<NA> -> unknown, anything else -> other. Category:
  unknown if the observed kind is unknown; for files, correct iff the normalized name equals the kernel path
  (as before); for other kinds, correct iff the observed kind equals the kernel kind; stale otherwise.
Predicted category uses fdsim3's engine entry at the same kind level.
(2) Each close is attributed to its kernel-side origin: 'stdio' if the descriptor descends (through dup/fcntl
copies and forks) from the 0/1/2 the launcher set up before the workload, else 'program'.
Configurations E1, E4, E8, E9 observed the same executions."""
import json, os, re, sys
from collections import Counter, defaultdict
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H); sys.path.insert(0, os.path.join(H, "..", "realwl"))
import fdsim5 as fs
import score_realwl as _sr
from score_realwl import norm_variants
PROGS = ["build", "git", "shell", "archive", "python", "text", "fileops", "perl", "edit", "makerec", "zip",
         "venv", "zipapp", "compileall", "gitlocal", "net"]
CFGS = ["E1", "E4", "E9", "ES"]
DUPS = {"dup", "dup2", "dup3"}


def kind_truth(t):
    if t is None: return None
    if t.startswith("/") and not t.startswith("/memfd:"): return "file"
    if t.startswith("pipe:"): return "pipe"
    if t.startswith("socket:") or t.startswith("UNIX") or t.startswith("TCP") or t.startswith("UDP") or t.startswith("NETLINK"): return "socket"
    return "other"


def kind_obs(ftype):
    if ftype in (None, "", "<NA>"): return "unknown"
    if ftype in ("file", "directory"): return "file"
    if ftype == "pipe": return "pipe"
    if ftype in ("ipv4", "ipv6", "unix", "netlink"): return "socket"
    return "other"


def load(path, rule):
    per = defaultdict(list)
    for ln in open(path, errors="replace"):
        if not ln.startswith("{") or ('"%s"' % rule) not in ln:
            continue
        o = json.loads(ln)["output_fields"]
        if o.get("evt.res") != "SUCCESS":
            continue
        per[(int(o["thread.tid"]), int(o["fd.num"]))].append((int(o["evt.time"]), o.get("fd.name"), o.get("fd.type"), int(o["proc.pid"])))
    for k in per:
        per[k].sort()
    return per


def origins(trace):
    """Kernel-side origin of the descriptor at every successful close, in trace order."""
    org, owner, pending, out, root, rex = {}, {}, {}, [], [None], [0]
    for tid, name, args, ret, deco in fs.parse(trace):
        if name == "@clone_start":
            pending[tid] = args; continue
        if tid not in owner:
            if root[0] is None:
                root[0] = tid; owner[tid] = tid; org[tid] = {}
            elif pending:
                p = list(pending)[-1]; o = owner.get(p, p)
                owner[tid] = o if "CLONE_FILES" in pending[p] else tid
                if owner[tid] == tid: org[tid] = dict(org.get(o, {}))
            else:
                owner[tid] = tid; org[tid] = {}
        t = org.setdefault(owner[tid], {}); a = fs.split_args(args)
        if name == "close":
            if ret == 0:
                out.append(t.get(fs.fdnum(a[0]), "launcher"))
                t.pop(fs.fdnum(a[0]), None)
            continue
        if name in fs.CLONES:
            pending.pop(tid, None)
            if ret and ret > 0 and ret not in owner:
                if "CLONE_FILES" in args: owner[ret] = owner[tid]
                else: owner[ret] = ret; org[ret] = dict(t)
            continue
        if ret is None or ret < 0:
            continue
        if name in fs.EXECS and tid == root[0]:
            rex[0] += 1
            if rex[0] == 2:                         # launcher has set up 0/1/2 and exec'd the workload
                for f in (0, 1, 2): t[f] = "stdio"
            continue
        if name in DUPS or (name == "fcntl" and len(a) > 1 and a[1] in ("F_DUPFD", "F_DUPFD_CLOEXEC")):
            if not (name in ("dup2", "dup3") and fs.fdnum(a[0]) == ret):
                t[ret] = t.get(fs.fdnum(a[0]), "program")
        elif name in fs.FD_CREATORS:
            t[ret] = "program" if rex[0] >= 2 else "launcher"
        elif name in ("recvmsg", "recvmmsg") and "SCM_RIGHTS" in args:
            for f in re.findall(r"cmsg_data=\[(\d+)<", args):
                t[int(f)] = "program" if rex[0] >= 2 else "launcher"
        elif name in fs.PAIR_CREATORS:
            for f in re.findall(r"(\d+)<(?:pipe|socket|UNIX|anon_inode)", args)[:2]:
                t[int(f)] = "program" if rex[0] >= 2 else "launcher"
    return out


def pred_kind_cat(x):
    if x["pred"] == "pre": return None
    obj = x["engine_obj"]; kt = kind_truth(x["truth"])
    if obj is None: return "unknown"
    o = str(obj)
    if o.startswith("MALFORMED:"): return "stale"
    ko = kind_truth(o)
    if kt == "file": return "correct" if o == x["truth"] else "stale"
    return "correct" if ko == kt else "stale"


def score(run, progs):
    caps = {c: set(json.load(open(os.path.join(H, "capture_%s.json" % c)))) for c in CFGS}
    res = {"drops": {}, "programs": {}}
    probes = {}
    for c in CFGS:
        d = os.path.join(run, c); dt = open(os.path.join(d, "drops.txt")).read()
        res["drops"][c] = sum(int(x) for x in re.findall(r"detected: (\d+)", dt)) if "detected" in dt else None
        probes[c] = (load(os.path.join(d, "falco.out"), "realwl close probe"), load(os.path.join(d, "falco.out"), "realwl open probe"))
    for p in progs:
        tr = os.path.join(run, p + ".strace"); og = origins(tr); pr = {}
        _sr.set_trace(tr)
        for c in CFGS:
            ops = []; cl = fs.simulate(tr, caps[c], opens=ops)
            cp, op = probes[c]; k = Counter(); conf = Counter(); miss = 0; err = Counter()
            for idx, x in enumerate(cl):
                key = (x["tid"], x["fd"]); i = k[key]; k[key] += 1; lst = cp.get(key, [])
                if i >= len(lst): miss += 1; continue
                pk = pred_kind_cat(x)
                if pk is None or x["truth"] is None: continue
                _, name, ftype, pid = lst[i]; kt = kind_truth(x["truth"]); ko = kind_obs(ftype)
                if ko == "unknown": obs = "unknown"
                elif kt == "file":
                    obs = "correct" if (ko == "file" and x["truth"].replace(" (deleted)", "") in norm_variants(name or "", pid, x["tid"])) else "stale"
                else:
                    obs = "correct" if ko == kt else "stale"
                conf[(kt, pk, obs)] += 1
                if obs != "correct": err[(kt, obs, og[idx] if idx < len(og) else "?")] += 1
            k2 = Counter(); oc = Counter(); omiss = 0
            for o in ops:
                key = (o["tid"], o["fd"]); i = k2[key]; k2[key] += 1; lst = op.get(key, [])
                if i >= len(lst): omiss += 1; continue
                if not fs.is_fs(o["truth"]) or o["pre_root"]: continue
                _, name, ftype, pid = lst[i]
                obs = "correct" if o["truth"].replace(" (deleted)", "") in norm_variants(name or "", pid, o["tid"]) else "malformed"
                oc[(o["pred"], obs)] += 1
            pr[c] = {"close_missing": miss, "opens_missing": omiss,
                     "n": {kt: sum(v for (a, b, cc), v in conf.items() if a == kt) for kt in ("file", "pipe", "socket", "other")},
                     "agree": sum(v for (a, b, cc), v in conf.items() if b == cc), "scored": sum(conf.values()),
                     "errors": {"%s|%s|%s" % kk: v for kk, v in sorted(err.items())},
                     "confusion": {"%s|%s->%s" % kk: v for kk, v in sorted(conf.items())},
                     "open_confusion": {"%s->%s" % kk: v for kk, v in sorted(oc.items())}}
        res["programs"][p] = pr
    return res


if __name__ == "__main__":
    print(json.dumps(score(sys.argv[1], sys.argv[2:] or PROGS), indent=1))
