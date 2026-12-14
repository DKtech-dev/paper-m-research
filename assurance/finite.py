"""Replay archived configuration checks, without relying on archived totals."""
import subprocess,sys,json
from pathlib import Path
if not __debug__:raise SystemExit('Assertions required')
n=lost=0
for seed in (20261215,77,4242):
    f,=Path('model').glob(f'OUTPUT_check_config_seed{seed}_*.json')
    old=json.loads(f.read_text())
    new=json.loads(subprocess.check_output([sys.executable,'-IB','model/check_config.py',str(old['n']),str(seed),str(old['max_len'])]))
    assert new['FAILURES']=={} and new['FAILURES']==old['FAILURES']
    for k,x in old['counts'].items():
        assert x==new['counts'][k],(seed,k,x,new['counts'][k])
    print(seed,new['counts']['field_views'],new['counts'].get('actual_flip_NOT_certificate'))
    n+=new['counts']['field_views']
    lost+=new['counts']['C2_fixed_monitor_GC_lost_with_more_capture']
assert (n,lost)==(2009176,10773)
print(n,lost)
