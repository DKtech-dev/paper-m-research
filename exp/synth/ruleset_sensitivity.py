#!/usr/bin/env python3
"""How much does the synthesized capture set depend on the ruleset, on whether outputs count as reads,
and on the map version?  Answers AI review 3, issue 5.
Usage (from exp/synth): python3 -I ruleset_sensitivity.py <libs-0.26.1 tree> <tmpdir> [out.json]"""
import json, subprocess, sys, os, re, yaml
L, TMP = sys.argv[1], sys.argv[2]; OUT = sys.argv[3] if len(sys.argv) > 3 else 'ruleset_sensitivity.json'
C = '../config/rules'
shipped = yaml.safe_load(open(f'{C}/falco_rules_0.45.2_shipped.yaml'))
def subset(name, pred):
    keep = [i for i in shipped if 'rule' not in i or pred(i)]
    p = os.path.join(TMP, f'sub_{name}.yaml'); yaml.safe_dump(keep, open(p, 'w')); return p, sum('rule' in i for i in keep)
ident = lambda i: bool(re.search(r'\b(user\.|group\.|thread\.cap)', i.get('condition', '')))
net = lambda i: bool(re.search(r'\b(fd\.(sip|cip|sport|cport|l4proto|net|sockfamily|rip|lip)|outbound|inbound)', i.get('condition', '')))
filer = lambda i: bool(re.search(r'\bfd\.(name|directory|filename)|open_write|open_read', i.get('condition', '')))
sets = {'shipped': ([f'{C}/falco_rules_0.45.2_shipped.yaml'], None),
        'shipped+harness+probes (Table 1)': ([f'{C}/falco_rules_0.45.2_shipped.yaml', f'{C}/fcx2_rules.yaml', f'{C}/fcx2_fd_rule.yaml', '../realwl4/probes.yaml'], None),
        'shipped+incubating': ([f'{C}/falco_rules_0.45.2_shipped.yaml', f'{C}/falco-incubating_rules.yaml'], None),
        'shipped+sandbox': ([f'{C}/falco_rules_0.45.2_shipped.yaml', f'{C}/falco-sandbox_rules.yaml'], None),
        'shipped+incubating+sandbox': ([f'{C}/falco_rules_0.45.2_shipped.yaml', f'{C}/falco-incubating_rules.yaml', f'{C}/falco-sandbox_rules.yaml'], None)}
for nm, pr in [('identity-only', ident), ('network-only', net), ('file-only', filer)]:
    p, n = subset(nm, pr); sets[f'shipped {nm} ({n} rules)'] = ([p], None)
res = {}
for nm, (paths, _) in sets.items():
    for co in (False, True):
        for mp in ('v1', 'v2'):
            cmd = ['python3', '-I', 'capsynth.py', *paths, '--parsers', f'{L}/userspace/libsinsp/parsers.cpp', '--event-table', f'{L}/driver/event_table.c',
                   '--map', mp, '--config', 'E1=../realwl4/capture_E1.json'] + (['--conditions-only'] if co else [])
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode: print(nm, r.stderr[-300:]); continue
            d = json.loads(r.stdout); k = f'{nm} | {"conditions" if co else "conditions+outputs"} | map {mp}'
            res[k] = {'S': len(d['synthesized_capture_set']), 'families': d['field_families_read'], 'rule_events': len(d['rule_events']),
                      'required_handled': len(d['custom_set']), 'handler_gaps': d['handler_gaps'], 'instrumentation_gaps': d['instrumentation_gaps'],
                      'default_gaps': d['configs']['E1']['capture_gaps'], 'S_set': d['synthesized_capture_set']}
            print(f"{k:75s} S={res[k]['S']:3d} fams={','.join(res[k]['families']):22s} handler_gaps={res[k]['handler_gaps']} default_gaps={res[k]['default_gaps']}")
json.dump(res, open(OUT, 'w'), indent=1)
