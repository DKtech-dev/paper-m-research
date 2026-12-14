import json
from pathlib import Path
for name,url in [s.split() for s in Path('joint/urls.txt').read_text().splitlines()]:
    row,=[r for r in json.loads(Path('joint/older.json').read_text()) if r['results_url']==url]
    data=row['raw_results_url']
    assert data.startswith('https://storage.googleapis.com/wptd-results/') and data.endswith('/report.json') and row['full_revision_hash'] in data
    print(name+'-raw',data)
