from pathlib import Path
from collections import defaultdict
import json
for year in (2023,2024):
    groups=defaultdict(dict)
    for x in json.loads(Path(f'reporting/runs{year}.json').read_text()):
        b=x['browser_name']
        if b not in ('chrome','firefox','safari') or 'stable' not in x['labels'] or x['time_end']>=f'{year}-12-14':continue
        g=groups[x['full_revision_hash']]
        if b not in g or g[b]['time_end']<x['time_end']:g[b]=x
    stamp,rev=max((min(x['time_end'] for x in g.values()),sha) for sha,g in groups.items() if len(g)==3)
    for b,x in sorted(groups[rev].items()):
        for suffix,k in [('', 'results_url'),('-raw','raw_results_url')]:
            url=x[k]
            assert url.startswith('https://storage.googleapis.com/') and rev in url
            print(f'{b}-{year}'+suffix,url)
