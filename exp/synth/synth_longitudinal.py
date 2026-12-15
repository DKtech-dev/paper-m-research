#!/usr/bin/env python3
"""Recompute synth_longitudinal.json: run capsynth.py on 11 Falco/libs release pairs and compare the
synthesized set with what each release selects by default and with repair+shipped rules (the selections
are read from Falco's own dry-run logs in ../census_long/dry/<falco>/).
Usage (from exp/synth): python3 -I synth_longitudinal.py <falco_tarballs_dir> <libs_sources_dir> <tmpdir> [out.json]
  <falco_tarballs_dir>/falco-<v>-x86_64/etc/falco/falco_rules.yaml   (official release tarballs, unpacked)
  <libs_sources_dir>/<libs>/userspace/libsinsp/parsers.cpp, driver/event_table.c   (falcosecurity/libs tags)"""
import json, subprocess, re, sys, os
T, L, TMP = sys.argv[1], sys.argv[2], sys.argv[3]
out_path = sys.argv[4] if len(sys.argv) > 4 else 'synth_longitudinal.json'
CL = '../census_long'
V = [('0.35.1', '0.11.3'), ('0.36.2', '0.13.4'), ('0.37.1', '0.14.3'), ('0.38.2', '0.17.3'), ('0.39.2', '0.18.2'), ('0.40.0', '0.20.0'),
     ('0.41.3', '0.21.0'), ('0.42.0', '0.22.1'), ('0.43.0', '0.23.1'), ('0.44.1', '0.25.4'), ('0.45.2', '0.26.1')]
def sel(f, c):
    t = open(f'{CL}/dry/{f}/dry_{c}.log').read()
    m = re.findall(r'syscalls selected in total \(final set\): (.*)', t)[-1]
    p = os.path.join(TMP, f'sel_{f}_{c}.json'); json.dump([x.strip() for x in m.split(',')], open(p, 'w')); return p
res = {}
for f, l in V:
    rules = f'{T}/falco-{f}-x86_64/etc/falco/falco_rules.yaml'
    out = subprocess.run(['python3', '-I', 'capsynth.py', rules, f'{CL}/census_rule.yaml', '--parsers', f'{L}/{l}/userspace/libsinsp/parsers.cpp',
                          '--event-table', f'{L}/{l}/driver/event_table.c', '--config', 'default=' + sel(f, 'def'),
                          '--config', 'repair_rules=' + sel(f, 'rep_def')], capture_output=True, text=True)
    if out.returncode: sys.exit(f'{f}: {out.stderr[-300:]}')
    d = json.loads(out.stdout)
    res[f] = {'libs': l, 'S': len(d['synthesized_capture_set']), 'handler_gaps': d['handler_gaps'], 'instrumentation_gaps': d['instrumentation_gaps'],
              'default_gaps': d['configs']['default']['capture_gaps'], 'repair_gaps': d['configs']['repair_rules']['capture_gaps'],
              'default_not_required': d['configs']['default']['captured_but_not_required']}
    r = res[f]; print(f, 'S', r['S'], '| default gaps', r['default_gaps'], '| repair gaps', len(r['repair_gaps']), '| handler gaps', r['handler_gaps'])
json.dump(res, open(out_path, 'w'), indent=1)
