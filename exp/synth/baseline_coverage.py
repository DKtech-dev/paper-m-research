#!/usr/bin/env python3
"""Recompute baseline_coverage.json: how many successful state-changing system calls in the W5 kernel
traces (strace -f -y, 16 programs) each capture set would not observe.  State-changing = in the
requirement map of capsynth.py; fcntl counts only F_DUPFD, F_DUPFD_CLOEXEC and F_SETFD.
Usage (from exp/synth): python3 -I baseline_coverage.py [out.json]
Needs ../realwl5/runs/w5/*.strace (evidence repository / history bundle; not in the paper repository)."""
import json, re, sys, glob
from collections import Counter
sys.path.insert(0, '.'); import capsynth as cs
out_path = sys.argv[1] if len(sys.argv) > 1 else 'baseline_coverage.json'
ea = set(open('eaudit_table1.txt').read().split('\n', 1)[1].split())
KWall = set(cs.FD) | set(cs.CWD) | set(cs.CRED) | set(cs.CAPS) | set(cs.PROC)
sets = {'eAudit (Table 1)': ea,
        'Falco default (E1)': set(json.load(open('../realwl4/capture_E1.json'))),
        'Falco repair+rules (E4)': set(json.load(open('../realwl4/capture_E4.json'))),
        'hand-fixed (E9)': set(json.load(open('../realwl4/capture_E9.json'))),
        'synthesized (ES)': set(json.load(open('../realwl5/capture_ES.json')))}
traces = sorted(glob.glob('../realwl5/runs/w5/*.strace'))
assert traces, 'W5 traces not found'
pat = re.compile(r'^\d+\s+(?:<\.\.\. )?([a-z0-9_]+)(?:\(| resumed>).*\)\s+=\s+(\d+)')
def merged(path):
    # join "<unfinished ...>" with the matching "<... name resumed>" line of the same pid
    pend = {}
    for ln in open(path, errors='replace'):
        ln = ln.rstrip('\n')
        m = re.match(r'^(\d+)\s+(.*) <unfinished \.\.\.>$', ln)
        if m: pend[m.group(1)] = m.group(2); continue
        m = re.match(r'^(\d+)\s+<\.\.\. [a-z0-9_]+ resumed>(.*)$', ln)
        if m and m.group(1) in pend: yield f'{m.group(1)}  {pend.pop(m.group(1))}{m.group(2)}'; continue
        yield ln
cnt = Counter(); fc = Counter()
for f in traces:
    for ln in merged(f):
        m = pat.match(ln)
        if m and m.group(1) in KWall: cnt[m.group(1)] += 1
        m = re.match(r'^\d+\s+fcntl\(\d+(?:<[^>]*>)?, (F_[A-Z_]+)', ln)
        if m and re.search(r'\)\s+=\s+\d+', ln): fc[m.group(1)] += 1
# all-calls view (fcntl counted for every command)
tot = sum(cnt.values()); res = {}
for n, s in sets.items():
    miss = sum(v for k, v in cnt.items() if k not in s)
    res[n] = {'size': len(s), 'required_not_captured': sorted(KWall - s), 'observed_missed': miss,
              'observed_missed_pct': round(100 * miss / tot, 2),
              'missed_by_call': dict(Counter({k: v for k, v in cnt.items() if k not in s}).most_common(6))}
d = {'trace_counts': dict(cnt), 'sets': res, 'eaudit_missing': sorted(KWall - ea)}
# state-only view (fcntl restricted to descriptor-table commands): the figures used in the paper
cs2 = Counter(cnt); cs2['fcntl'] = fc['F_DUPFD'] + fc['F_DUPFD_CLOEXEC'] + fc['F_SETFD']
tot2 = sum(cs2.values()); out = {}
for n, s in sets.items():
    miss = sum(v for k, v in cs2.items() if k not in s)
    out[n] = {'observed_missed': miss, 'pct': round(100 * miss / tot2, 2), 'by_call': {k: v for k, v in cs2.items() if k not in s and v}}
    print(f'{n:26s} missed {miss}/{tot2} ({100 * miss / tot2:.2f}%) {out[n]["by_call"]}')
d['trace_counts_state_only'] = dict(cs2); d['observed_missed_state_only'] = out; d['fcntl_cmds'] = dict(fc)
json.dump(d, open(out_path, 'w'), indent=1)
