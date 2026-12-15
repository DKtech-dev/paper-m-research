#!/usr/bin/env python3
"""Bounded machine check of Theorem 2 (capture sufficiency and read-point-aware necessity) on a small
model of Linux descriptor-table and cwd semantics.

Kernel model (subset of the real semantics, see paper):
  state = (fd table: fd -> (object, cloexec), cwd); lowest-free-descriptor allocation; NFD slots.
  objects: path strings ('/a', '/a/x', ...) or pipe ends ('pipe0r', ...); directories are '/a', '/b'.
Writers (system calls that change the projection):
  open(path, cloexec), openat(dirfd, rel), dup(fd), dup2(old,new), dup3(old,new), fcntl_dupfd(fd),
  fcntl_setfd(fd, flag), close(fd), close_range(lo), pipe(), chdir(dir), fchdir(fd), execve()
Read points (where a rule reads a field):
  OPEN : name of the descriptor an open/openat returns (depends on cwd and on dirfd)
  CLOSE: name of the descriptor being closed
  USE  : name of the descriptor a read/write uses
Observation of a captured call = (call, arguments, return value). Uncaptured calls produce nothing.
The rule's own read events are always captured.

Checks
  S (sufficiency): if every writer is captured, a mirror that applies each observed call with the kernel's
    semantics equals the kernel projection after every step (exhaustive up to length L).
  N (necessity): for each writer w and read-point kind r, search for two runs with IDENTICAL observation
    sequences (calls, args AND return values) when w is not captured, whose kernel field values at the final
    read point differ.  A witness shows the field is not determined, so no reconstruction is guaranteed
    correct (Theorem 1).  No witness up to L means w is not needed for r within the bound.
"""
import itertools, json, sys
from collections import defaultdict

import os
MODEL = os.environ.get('THM2_MODEL', 'A')   # A: names and cwd (no close-on-exec); B: close-on-exec
NFD = 3
DIRS = ['/a', '/b'] if MODEL == 'A' else ['/a']
RELS = ['x']
CLOEXEC = MODEL == 'B'
INIT = (((0, ('/dev/tty', False)),), '/a')   # fd 0 open; cwd /a

def norm(tbl): return tuple(sorted((k, (v[0], v[1] and CLOEXEC)) for k, v in tbl.items()))
def lowest(tbl, start=0):
    for i in range(start, NFD):
        if i not in tbl: return i
    return None
def resolve(cwd, p): return p if p.startswith('/') else cwd.rstrip('/') + '/' + p

def step(state, op):
    """Apply op to kernel state; return (new_state, ret). ret is an int or 'E' (error)."""
    tbl = dict(state[0]); cwd = state[1]; name = op[0]; a = op[1:]
    if name == 'open':
        fd = lowest(tbl)
        if fd is None: return state, 'E'
        tbl[fd] = (resolve(cwd, a[0]), a[1]); return (norm(tbl), cwd), fd
    if name == 'openat':
        d, rel = a
        if d not in tbl or not tbl[d][0] in DIRS: return state, 'E'
        fd = lowest(tbl)
        if fd is None: return state, 'E'
        tbl[fd] = (tbl[d][0] + '/' + rel, False); return (norm(tbl), cwd), fd
    if name == 'dup':
        if a[0] not in tbl: return state, 'E'
        fd = lowest(tbl)
        if fd is None: return state, 'E'
        tbl[fd] = (tbl[a[0]][0], False); return (norm(tbl), cwd), fd
    if name in ('dup2', 'dup3'):
        o, n = a
        if o not in tbl or (name == 'dup3' and o == n): return state, 'E'
        if o != n: tbl[n] = (tbl[o][0], name == 'dup3')
        return (norm(tbl), cwd), n
    if name == 'fcntl_dupfd':
        if a[0] not in tbl: return state, 'E'
        fd = lowest(tbl, a[1])
        if fd is None: return state, 'E'
        tbl[fd] = (tbl[a[0]][0], False); return (norm(tbl), cwd), fd
    if name == 'fcntl_setfd':
        if a[0] not in tbl: return state, 'E'
        tbl[a[0]] = (tbl[a[0]][0], a[1]); return (norm(tbl), cwd), 0
    if name == 'close':
        if a[0] not in tbl: return state, 'E'
        del tbl[a[0]]; return (norm(tbl), cwd), 0
    if name == 'close_range':
        for k in [k for k in tbl if k >= a[0]]: del tbl[k]
        return (norm(tbl), cwd), 0
    if name == 'pipe':
        r = lowest(tbl)
        if r is None: return state, 'E'
        tbl[r] = ('pipe', False); w = lowest(tbl)
        if w is None: return state, 'E'
        tbl[w] = ('pipe', False); return (norm(tbl), cwd), (r, w)
    if name == 'eventfd':
        fd = lowest(tbl)
        if fd is None: return state, 'E'
        tbl[fd] = ('anon', False); return (norm(tbl), cwd), fd
    if name == 'chdir':
        return (norm(tbl), a[0]), 0
    if name == 'fchdir':
        if a[0] not in tbl or tbl[a[0]][0] not in DIRS: return state, 'E'
        return (norm(tbl), tbl[a[0]][0]), 0
    if name == 'execve':
        for k in [k for k, v in tbl.items() if v[1]]: del tbl[k]
        return (norm(tbl), cwd), 0
    if name == 'use':   # a read/write on a descriptor: reads, changes nothing
        return state, (0 if a[0] in tbl else 'E')
    raise ValueError(name)

FDS = range(NFD)
_WRITERS = {
    'open': [('open', p, c) for p in DIRS + RELS for c in (False, True)],
    'openat': [('openat', d, r) for d in FDS for r in RELS],
    'dup': [('dup', f) for f in FDS],
    'dup2': [('dup2', o, n) for o in FDS for n in FDS],
    'dup3': [('dup3', o, n) for o in FDS for n in FDS if o != n],
    'fcntl_dupfd': [('fcntl_dupfd', f, m) for f in FDS for m in (0, 2)],
    'fcntl_setfd': [('fcntl_setfd', f, c) for f in FDS for c in (False, True)],
    'close': [('close', f) for f in FDS],
    'close_range': [('close_range', lo) for lo in (1, 2)],
    'pipe': [('pipe',)],
    'eventfd': [('eventfd',)],
    'chdir': [('chdir', d) for d in DIRS],
    'fchdir': [('fchdir', f) for f in FDS],
    'execve': [('execve',)],
}
A_ONLY = {'openat', 'dup2', 'pipe', 'chdir', 'fchdir', 'close_range'}
B_ONLY = {'fcntl_setfd', 'execve'}
WRITERS = {k: ([o for o in v if not (o[0] == 'open' and o[2])] if (k == 'open' and MODEL == 'A') else v)
           for k, v in _WRITERS.items() if (k not in B_ONLY if MODEL == 'A' else k not in A_ONLY)}
if MODEL == 'B': WRITERS['open'] = [('open', 'x', c) for c in (False, True)] + [('open', '/a', False)]
READS = {'OPEN': [('open', 'x', False)] + [('openat', d, 'x') for d in FDS],
         'CLOSE': [('close', f) for f in FDS], 'USE': [('use', f) for f in FDS]}

def field_at_read(state, rop):
    """Kernel value the rule reads at read event rop in state (None if the event fails)."""
    s2, ret = step(state, rop)
    if ret == 'E': return None
    if rop[0] in ('open', 'openat'): return dict(s2[0])[ret][0]
    return dict(state[0])[rop[1]][0]

def _unused_reachable_runs(L, ops):
    """All (observation-producing) runs of length <= L from INIT: yields (trace_ops, rets, state)."""
    frontier = [((), (), INIT)]
    for _ in range(L):
        nxt = []
        for seq, rets, st in frontier:
            for op in ops:
                s2, r = step(st, op)
                nxt.append((seq + (op,), rets + (r,), s2))
        yield from frontier
        frontier = nxt
    yield from frontier

def obs(seq, rets, hidden):
    return tuple((op, r) for op, r in zip(seq, rets) if op[0] not in hidden)

U = '?'   # unknown
def mstep(m, op, ret):
    """Event-sourcing mirror (Falco-like): applies an OBSERVED call using its arguments and return value.
    m = (dict fd -> (name, cloexec), cwd). Unknown sources give unknown entries (abstaining handlers)."""
    tbl = dict(m[0]); cwd = m[1]; n = op[0]; a = op[1:]
    if ret == 'E' or n == 'use': return m
    if n == 'open': tbl[ret] = (resolve(cwd, a[0]) if cwd != U or a[0].startswith('/') else U, a[1])
    elif n == 'openat': tbl[ret] = ((tbl[a[0]][0] + '/' + a[1]) if a[0] in tbl and tbl[a[0]][0] != U else U, False)
    elif n in ('dup', 'fcntl_dupfd'): tbl[ret] = (tbl[a[0]][0] if a[0] in tbl else U, False)
    elif n in ('dup2', 'dup3'):
        if a[0] != a[1]: tbl[a[1]] = (tbl[a[0]][0] if a[0] in tbl else U, n == 'dup3')
    elif n == 'fcntl_setfd':
        if a[0] in tbl: tbl[a[0]] = (tbl[a[0]][0], a[1])
    elif n == 'close': tbl.pop(a[0], None)
    elif n == 'close_range':
        for k in [k for k in tbl if k >= a[0]]: del tbl[k]
    elif n == 'pipe': tbl[ret[0]] = ('pipe', False); tbl[ret[1]] = ('pipe', False)
    elif n == 'eventfd': tbl[ret] = ('anon', False)
    elif n == 'chdir': cwd = a[0]
    elif n == 'fchdir': cwd = tbl[a[0]][0] if a[0] in tbl else U
    elif n == 'execve':
        for k in [k for k, v in tbl.items() if v[1]]: del tbl[k]
    return (tbl, cwd)

def mirror_value(m, rop, ret):
    if rop[0] in ('open', 'openat'):
        m2 = mstep(m, rop, ret); return m2[0].get(ret, (U,))[0]
    return m[0].get(rop[1], (U,))[0]

def event_sourcing(L, hidden_sets):
    """For each hidden set H: is there a run (H hidden) ending in a successful read where the mirror is
    WRONG (a different name) or UNKNOWN?  Exhaustive DFS up to L steps before the read."""
    allops = [o for v in WRITERS.values() for o in v]
    res = {}
    for hname, H in hidden_sets.items():
        found = {rk: {'wrong': None, 'unknown': None} for rk in READS}
        def dfs(st, m, seq, depth):
            for rk, rops in READS.items():
                for rop in rops:
                    s2, rr = step(st, rop)
                    if rr == 'E': continue
                    kv = field_at_read(st, rop); mv = mirror_value(m, rop, rr)
                    if mv != kv:
                        kind = 'unknown' if mv == U else 'wrong'
                        if found[rk][kind] is None: found[rk][kind] = [list(x) for x in seq] + [list(rop)]
            if depth == L: return
            for op in allops:
                s2, r = step(st, op)
                m2 = m if op[0] in H else mstep(m, op, r)
                dfs(s2, m2, seq + ((op[0] + ('*' if op[0] in H else ''),) + op[1:],), depth + 1)
        dfs(INIT, ({k: v for k, v in INIT[0]}, INIT[1]), (), 0)
        res[hname] = found
    return res

def freeze(m): return (tuple(sorted((k, (v[0], v[1] and CLOEXEC)) for k, v in m[0].items())), m[1])
def thaw(f): return (dict(f[0]), f[1])
ALLOPS = [o for v in WRITERS.values() for o in v]
M0 = freeze(({k: v for k, v in INIT[0]}, INIT[1]))

def es_graph(H):
    """Exact: explore all reachable (kernel, mirror) pairs when the writers in H are not captured."""
    par = {(INIT, M0): None}; todo = [(INIT, M0)]
    found = {rk: {'wrong': None, 'unknown': None} for rk in READS}
    while todo:
        node = todo.pop(); st, mf = node; m = thaw(mf)
        for rk, rops in READS.items():
            if found[rk]['wrong'] and found[rk]['unknown']: continue
            for rop in rops:
                s2, rr = step(st, rop)
                if rr == 'E': continue
                kv = field_at_read(st, rop); mv = mirror_value(m, rop, rr)
                if mv != kv:
                    kind = 'unknown' if mv == U else 'wrong'
                    if found[rk][kind] is None: found[rk][kind] = (node, rop)
        for op in ALLOPS:
            s2, r = step(st, op)
            m2 = mf if op[0] in H else freeze(mstep(m, op, r))
            q = (s2, m2)
            if q not in par: par[q] = (node, op); todo.append(q)
    for rk in found:
        for kind in found[rk]:
            if found[rk][kind]:
                node, rop = found[rk][kind]; ops = [list(rop)]
                while par[node] is not None:
                    node, op = par[node]; ops.insert(0, [op[0] + ('*' if op[0] in H else '')] + list(op[1:]))
                found[rk][kind] = ops
    return found, len(par)

def info_graph(H):
    """Exact: explore pairs of kernel states reachable by two runs with identical observations when H is
    hidden (hidden steps interleave freely; observed steps must agree on call, arguments and return).
    A pair where a read succeeds in both with the same return but different field values is a witness
    that the field is not determined, so no estimator is guaranteed correct there."""
    start = (INIT, INIT); seen = {start: None}; todo = [start]
    hid = [o for o in ALLOPS if o[0] in H]; vis = [o for o in ALLOPS if o[0] not in H]
    wit = {rk: None for rk in READS}
    while todo:
        p = todo.pop(); a, b = p
        for rk, rops in READS.items():
            if wit[rk]: continue
            for rop in rops:
                sa, ra = step(a, rop); sb, rb = step(b, rop)
                if ra == 'E' or ra != rb: continue
                va, vb = field_at_read(a, rop), field_at_read(b, rop)
                if va != vb:
                    wit[rk] = {'read': list(rop), 'values': [va, vb], 'pair': [a, b]}; break
        succ = []
        for op in hid:
            succ.append((step(a, op)[0], b)); succ.append((a, step(b, op)[0]))
        for op in vis:
            sa, ra = step(a, op); sb, rb = step(b, op)
            if ra == rb: succ.append((sa, sb))
        for q in succ:
            if q not in seen: seen[q] = 1; todo.append(q)
    return wit, len(seen)

def sufficiency():
    found, n = es_graph(set())
    ok = all(v['wrong'] is None and v['unknown'] is None for v in found.values())
    return ok, n

if __name__ == '__main__':
    out = {'model': {'NFD': NFD, 'DIRS': DIRS, 'RELS': RELS, 'writers': list(WRITERS), 'reads': list(READS)}}
    ok, n = sufficiency(); out['sufficiency'] = {'holds': ok, 'states': n}
    print('Sufficiency (all writers captured): mirror == kernel at every successful read in all', n, 'reachable states:', ok)
    print('model', MODEL, 'writers', list(WRITERS))
    sets = {w: {w} for w in WRITERS}
    if MODEL == 'A':
        sets.update({'pipe+eventfd': {'pipe', 'eventfd'}, 'close+eventfd': {'close', 'eventfd'},
                     'close_range+eventfd': {'close_range', 'eventfd'},
                     'E4-like {fcntl_dupfd,pipe,eventfd,close_range}': {'fcntl_dupfd', 'pipe', 'eventfd', 'close_range'},
                     'E9-like {eventfd,close_range}': {'eventfd', 'close_range'}})
    else:
        sets.update({'fcntl_setfd+eventfd': {'fcntl_setfd', 'eventfd'}, 'execve+eventfd': {'execve', 'eventfd'}})
    res = {}
    print(f"{'hidden set':44s} event-sourcing OPEN/CLOSE/USE (W=wrong,U=unknown) | info-theoretic undetermined")
    for h, H in sets.items():
        es, n1 = es_graph(H); inf, n2 = info_graph(H)
        res[h] = {'event_sourcing': es, 'info': inf, 'states': [n1, n2]}
        e = ' '.join(f"{'W' if es[r]['wrong'] else '.'}{'U' if es[r]['unknown'] else '.'}" for r in READS)
        i = ' '.join(('nec' if inf[r] else ' - ') for r in READS)
        print(f"{h:44s} {e:24s} | {i}   states {n1}/{n2}", flush=True)
    out['results'] = res
    json.dump(out, open(sys.argv[1] if len(sys.argv) > 1 else f'thm2_result_{MODEL}.json', 'w'), indent=1, default=str)
