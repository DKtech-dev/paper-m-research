#!/usr/bin/env python3
"""Count, in the unfiltered census traces, successful calls to writers outside map v1 (found by exp/kmap),
by sub-command where it matters, and all calls by name for a symmetric list comparison."""
import re, glob, json, sys
from collections import Counter
sys.path.insert(0, '../synth'); import capsynth as cs
def merged(path):
    pend = {}
    for ln in open(path, errors='replace'):
        ln = ln.rstrip('\n')
        m = re.match(r'^(\d+)\s+(.*) <unfinished \.\.\.>$', ln)
        if m: pend[m.group(1)] = m.group(2); continue
        m = re.match(r'^(\d+)\s+<\.\.\. [a-z0-9_]+ resumed>(.*)$', ln)
        if m and m.group(1) in pend: yield f'{m.group(1)}  {pend.pop(m.group(1))}{m.group(2)}'; continue
        yield ln
OUT_OF_MAP = set(cs.MAP_V2_EXTRA['fd']) | set(cs.MAP_V2_EXTRA['cwd'])
allc = Counter(); sub = Counter(); ok = re.compile(r'\)\s+=\s+(\d+)')
for f in sorted(glob.glob('runs/census/*.strace')):
    for ln in merged(f):
        m = re.match(r'^\d+\s+([a-z0-9_]+)\((.*)', ln)
        if not m or not ok.search(ln): continue
        n = m.group(1); allc[n] += 1
        if n == 'ioctl':
            c = re.match(r'\d+(?:<[^>]*>)?, ([A-Z0-9_]+|_IOC\([^)]*\)|0x[0-9a-f]+)', m.group(2)); sub[f'ioctl {c.group(1) if c else "?"}'] += 1
        elif n in ('getsockopt', 'setsockopt'):
            c = re.match(r'\d+(?:<[^>]*>)?, \w+, (\w+)', m.group(2)); sub[f'{n} {c.group(1) if c else "?"}'] += 1
        elif n == 'fcntl':
            c = re.match(r'\d+(?:<[^>]*>)?, (F_\w+)', m.group(2)); sub[f'fcntl {c.group(1) if c else "?"}'] += 1
        elif n in OUT_OF_MAP and n not in ('read', 'readv', 'pread64'): sub[n] += 1
fan_reads = 0   # read() on a fanotify descriptor would show <anon_inode:[fanotify]>
for f in glob.glob('runs/census/*.strace'):
    fan_reads += sum(1 for ln in open(f, errors='replace') if re.search(r'\bread\(\d+<anon_inode:\[fanotify\]>', ln))
KWall = set(cs.FD) | set(cs.CWD) | set(cs.CRED) | set(cs.CAPS) | set(cs.PROC)
ea = set(open('../synth/eaudit_table1.txt').read().split('\n', 1)[1].split())
out = {'total_successful_calls': sum(allc.values()), 'distinct_calls': len(allc), 'out_of_map_v1_by_command': dict(sub.most_common()),
       'fanotify_reads': fan_reads, 'calls_by_name': dict(allc.most_common()),
       'symmetric': {'in_eaudit_not_map': sorted(ea - KWall), 'in_map_not_eaudit': sorted(KWall - ea),
                     'observed_in_eaudit_not_map': {k: allc[k] for k in sorted(ea - KWall) if allc[k]},
                     'observed_in_map_not_eaudit': {k: allc[k] for k in sorted(KWall - ea) if allc[k]}}}
json.dump(out, open('census6.json', 'w'), indent=1)
print('successful calls', out['total_successful_calls'], 'distinct', out['distinct_calls'])
for k, v in sub.most_common(): print(f'  {k}: {v}')
print('fanotify reads', fan_reads); print('observed in map, not in eAudit:', out['symmetric']['observed_in_map_not_eaudit'])
print('observed in eAudit, not in map:', out['symmetric']['observed_in_eaudit_not_map'])
