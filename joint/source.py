import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit
groups=defaultdict(dict)
for x in json.loads(Path('joint/older.json').read_text()):
    if x['browser_name'] not in ['chrome','firefox','safari'] or 'stable' not in x['labels'] or x['time_end']>='2025-12-14':continue
    g=groups[x['full_revision_hash']];b=x['browser_name']
    if b not in g or g[b]['time_end']<x['time_end']:g[b]=x
stamp,sha=max((min(x['time_end'] for x in g.values()),sha) for sha,g in groups.items() if len(g)==3)
for name,x in sorted(groups[sha].items()):
    url=x['results_url']
    assert urlsplit(url).netloc=='storage.googleapis.com' and url.startswith('https://') and sha in url
    print(name+'-2025',url)
