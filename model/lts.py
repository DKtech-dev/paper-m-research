"""Finite labelled-transition-system framework for MODEL_v3 (paper M).

Kernel: states X = product of field domains, initial set X0, labels (observable / unobservable),
nondeterministic step tables. Observation of an observable step (x --s--> x2):
    o = (s, rc(x), tuple(x2[g] for g in READ(s)))
i.e. label (incl. arguments), a return-code-like predicate of the PRE-state, and READ post-values.
Monitor: deterministic, state q = reconstructed vector, update mu(q, o).

Two independent estimators of the consistent set E(h):
  est_recursive: E(eps)=X0; E(h.o) = Post_o(UR(E(h)))       (observer construction)
  est_bruteforce: enumerate all runs explicitly (bounded unobservable steps), group by projection.
E(h) is the set of kernel states possible immediately after the last observed event of h.
"""
import itertools
from collections import defaultdict


class System:
    def __init__(self, doms, X0, labels):
        # labels: name -> dict(obs=bool, step={x: [x2,...]}, R=tuple(fields), rc={x:int} or None)
        self.doms = [tuple(d) for d in doms]
        self.k = len(doms)
        self.X = list(itertools.product(*self.doms))
        self.X0 = frozenset(X0)
        self.labels = labels
        self.obs_labels = [s for s, L in labels.items() if L['obs']]
        self.unobs_labels = [s for s, L in labels.items() if not L['obs']]

    def succ(self, x, s):
        return self.labels[s]['step'].get(x, [])

    def obs(self, x, s, x2):
        L = self.labels[s]
        if not L['obs']:
            return None
        rc = L['rc'][x] if L.get('rc') is not None else 0
        return (s, rc, tuple(x2[g] for g in L['R']))

    def UR(self, E):
        seen = set(E)
        stack = list(E)
        while stack:
            x = stack.pop()
            for s in self.unobs_labels:
                for x2 in self.succ(x, s):
                    if x2 not in seen:
                        seen.add(x2)
                        stack.append(x2)
        return frozenset(seen)

    def post(self, E, o):
        s = o[0]
        out = set()
        for x in self.UR(E):
            for x2 in self.succ(x, s):
                if self.obs(x, s, x2) == o:
                    out.add(x2)
        return frozenset(out)

    def enabled_obs(self, E):
        res = set()
        for x in self.UR(E):
            for s in self.obs_labels:
                for x2 in self.succ(x, s):
                    res.add(self.obs(x, s, x2))
        return sorted(res, key=repr)


class Monitor:
    """Deterministic reconstruction. q0: tuple; upd(q, o) -> tuple."""
    def __init__(self, q0, upd):
        self.q0 = tuple(q0)
        self.upd = upd

    def run(self, h):
        q = self.q0
        for o in h:
            q = self.upd(q, o)
        return q


def est_recursive(sys_, h):
    E = sys_.X0
    for o in h:
        E = sys_.post(E, o)
    return E


def est_bruteforce(sys_, max_obs):
    """Independent implementation: explicit run enumeration. Returns {h: set(final states)} for all
    histories of length <= max_obs. Between observed steps at most |X|-1 unobservable steps are
    needed (pigeonhole: any longer unobservable path revisits a state)."""
    bound = max(len(sys_.X) - 1, 0)
    out = defaultdict(set)
    for x0 in sys_.X0:
        out[()].add(x0)
    frontier = [((), x0) for x0 in sys_.X0]
    for _ in range(max_obs):
        nxt = []
        for h, x in frontier:
            # all states reachable by <= bound unobservable steps (explicit paths, not closure)
            layer = {x}
            reach = {x}
            for _ in range(bound):
                new = set()
                for y in layer:
                    for s in sys_.unobs_labels:
                        for y2 in sys_.succ(y, s):
                            new.add(y2)
                layer = new - reach
                reach |= new
                if not layer:
                    break
            for y in reach:
                for s in sys_.obs_labels:
                    for y2 in sys_.succ(y, s):
                        o = sys_.obs(y, s, y2)
                        h2 = h + (o,)
                        out[h2].add(y2)
                        nxt.append((h2, y2))
        frontier = list(set(nxt))
    return {h: frozenset(v) for h, v in out.items()}


def histories(sys_, max_obs):
    """All non-empty-estimate histories up to length max_obs, via the observer."""
    res = [((), sys_.X0)]
    frontier = [((), sys_.X0)]
    for _ in range(max_obs):
        nxt = []
        for h, E in frontier:
            for o in sys_.enabled_obs(E):
                E2 = sys_.post(E, o)
                if E2:
                    nxt.append((h + (o,), E2))
        res += nxt
        frontier = nxt
    return res


# ---- coherence notions -------------------------------------------------------------------
def status(E, f, v):
    """GC / U / GI / EMPTY for field f with monitor value v over consistent set E."""
    if not E:
        return 'EMPTY'
    vals = {x[f] for x in E}
    if vals == {v}:
        return 'GC'
    if v in vals:
        return 'U'
    return 'GI'


def determined(E, f):
    return len({x[f] for x in E}) == 1
