#!/usr/bin/env python3
"""PREREG-W6 analysis: join probe records across Falco instances by (thread.tid, fd.num, k), the k-th such event in
time order within each instance (each instance timestamps independently, so evt.time differs; deviation from
the protocol's join key, recorded in RESULTS_W6.md), and compare
(fd.name, fd.type) of each configuration with the capture-everything reference ALL.
Usage: python3 -I compare6.py runs/w6a [runs/w6b ...] > out"""
import json, sys
from collections import Counter, defaultdict
def load(path, rule):
    ev = []
    for ln in open(path, errors='replace'):
        if f'"rule":"{rule}"' not in ln: continue
        o = json.loads(ln)['output_fields']; ev.append((o['evt.time'], o['thread.tid'], o['fd.num'], o['fd.name'], o['fd.type'], o['proc.pid']))
    d = {}; cnt = Counter()
    for t, tid, fd, name, typ, pid in sorted(ev):
        k = (tid, fd, cnt[(tid, fd)]); cnt[(tid, fd)] += 1; d[k] = (name, typ, pid)
    return d
res = {}
for run in sys.argv[1:]:
    for rule, tag in (('realwl close probe', 'close'), ('realwl open probe', 'open')):
        recs = {c: load(f'{run}/{c}/falco.out', rule) for c in ('E1', 'ES', 'ALL')}
        keys = set(recs['ALL']); r = {'joined_ALL': len(keys)}
        for c in ('E1', 'ES'):
            miss = len(keys ^ set(recs[c]))
            dis = [(k, recs[c][k], recs['ALL'][k]) for k in keys & set(recs[c]) if recs[c][k][:2] != recs['ALL'][k][:2]]
            r[c] = {'unmatched': miss, 'disagree': len(dis), 'by_kind': dict(Counter(a[1] or '?' for _, _, a in dis)),
                    'examples': [{'key': list(k), c: list(x[:2]), 'ALL': list(a[:2])} for k, x, a in sorted(dis)[:12]]}
        both = [k for k in keys if all(k in recs[c] for c in ('E1', 'ES'))]
        r['E1_vs_ES_disagree'] = sum(recs['E1'][k][:2] != recs['ES'][k][:2] for k in both)
        res[f'{run}|{tag}'] = r
        print(run, tag, 'joined', len(keys), '| E1 vs ALL disagree', r['E1']['disagree'], r['E1']['by_kind'], 'unmatched', r['E1']['unmatched'],
              '| ES vs ALL disagree', r['ES']['disagree'], r['ES']['by_kind'], 'unmatched', r['ES']['unmatched'], '| E1 vs ES', r['E1_vs_ES_disagree'])
json.dump(res, open('compare6.json', 'w'), indent=1)
