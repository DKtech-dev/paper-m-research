"""Classify public files that mention base_syscalls (GitHub code search, 479 results, 2026-12-14).
For each YAML document, find every mapping key 'base_syscalls' at any depth (plain falco.yaml or Helm
values under falco:/config:) and record repair (true/false/absent) and custom_set (empty/non-empty).
Aggregate by repository, excluding the vendor organization (falcosecurity). A repository 'enables repair'
if any of its configurations sets repair true; 'custom_set without repair' if a configuration has a
non-empty custom_set and repair not true (the replacement behaviour measured in the paper, E5/E7).
Text mentions outside YAML (e.g. `--set falco.base_syscalls.repair=true`) are counted separately."""
import json, os, re, yaml
from collections import defaultdict, Counter
items = json.load(open("items.json"))

def walk(o, found):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "base_syscalls" and isinstance(v, dict):
                found.append(v)
            walk(v, found)
    elif isinstance(o, list):
        for v in o:
            walk(v, found)

per_repo = defaultdict(lambda: {"yaml_blocks": 0, "repair_true": 0, "custom_nonempty_no_repair": 0,
                                "custom_nonempty": 0, "text_repair_true": 0, "files": 0})
kinds = Counter()
for it in items:
    repo = it["repo"]
    if it["owner"].lower() == "falcosecurity":
        kinds["vendor_excluded"] += 1; continue
    try:
        txt = open("blobs/" + it["sha"], encoding="utf-8", errors="replace").read()
    except FileNotFoundError:
        kinds["missing"] += 1; continue
    r = per_repo[repo]; r["files"] += 1
    found = []
    if it["path"].endswith((".yaml", ".yml")):
        try:
            for doc in yaml.safe_load_all(txt):
                walk(doc, found)
            kinds["yaml_parsed"] += 1
        except Exception:
            kinds["yaml_error"] += 1
    else:
        kinds["non_yaml"] += 1
    for b in found:
        r["yaml_blocks"] += 1
        rep = b.get("repair")
        cs = b.get("custom_set") or []
        rep_true = rep is True or str(rep).lower() == "true"
        r["repair_true"] += rep_true
        r["custom_nonempty"] += bool(cs)
        r["custom_nonempty_no_repair"] += bool(cs) and not rep_true
    if any(re.search(r"base_syscalls\.repair\s*=\s*\"?true", ln) and not ln.lstrip().startswith("#")
           for ln in txt.splitlines()):   # uncommented text settings only (upstream docs comments excluded)
        r["text_repair_true"] += 1

repos = {k: v for k, v in per_repo.items()}
with_block = {k: v for k, v in repos.items() if v["yaml_blocks"]}
summary = {
    "search_results": len(items), "file_kinds": dict(kinds),
    "repositories_non_vendor": len(repos),
    "repositories_with_yaml_base_syscalls_block": len(with_block),
    "repos_repair_true": sum(v["repair_true"] > 0 for v in with_block.values()),
    "repos_custom_set_nonempty": sum(v["custom_nonempty"] > 0 for v in with_block.values()),
    "repos_custom_set_without_repair": sum(v["custom_nonempty_no_repair"] > 0 for v in with_block.values()),
    "repos_repair_true_text_only": sum(v["text_repair_true"] > 0 and v["repair_true"] == 0 for v in repos.values()),
}
json.dump(summary, open("summary.json", "w"), indent=1)
json.dump(repos, open("per_repo_private.json", "w"), indent=1)
print(json.dumps(summary, indent=1))
