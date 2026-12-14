"""Print fixed public sources only. No automatic download or execution."""
from pathlib import Path
import json
rows=json.load(open(Path(__file__).with_name('runs.json')))
for b in ['chrome','firefox','safari']:
    eligible=[r for r in rows if r['browser_name']==b and 'stable' in r['labels'] and r['time_end']<'2026-12-14']
    row=max(eligible,key=lambda r:r['time_end'])
    assert row['full_revision_hash']=='3d7a5a5ccb0373abe7072dab20be08072ac99753'
    print(b+'-res',row['results_url'])
    print(b+'-raw.full',row['raw_results_url'])
print('p.json','https://privacytests.org/index.json')
