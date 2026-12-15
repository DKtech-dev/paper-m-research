"""Static reachability of descriptor-name fields in Falco 0.45.2's shipped default rules (textual, after
recursive macro and list expansion). For each enabled rule whose condition mentions fd.name, fd.directory,
fd.filename or fd.nameraw, report the event types its condition can match. Usage: python3 -I reach.py <rules.yaml>"""
import re, sys, json, yaml
items = yaml.safe_load(open(sys.argv[1]))
macros = {i["macro"]: i["condition"] for i in items if "macro" in i}
lists = {i["list"]: i["items"] for i in items if "list" in i}
def expand(c, depth=0):
    if depth > 20: return c
    def rep(m):
        w = m.group(0)
        return "(" + expand(macros[w], depth + 1) + ")" if w in macros else w
    return re.sub(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", rep, c)
FIELDS = re.compile(r"\bfd\.(name|directory|filename|nameraw)\b")
EVT = re.compile(r"evt\.type\s*(?:=|in)\s*\(?([^)\n]*?)\)?(?:\s+and|\s+or|\s*\)|$)")
out = []
for i in items:
    if "rule" not in i or i.get("enabled", True) is False: continue
    c = expand(i.get("condition", ""))
    if not FIELDS.search(c): continue
    ev = set()
    for m in re.finditer(r"evt\.type\s*=\s*([a-z_0-9]+)", c): ev.add(m.group(1))
    for m in re.finditer(r"evt\.type\s+in\s*\(([^)]*)\)", c):
        for t in m.group(1).split(","):
            t = t.strip()
            if t in lists: ev.update(x for x in lists[t])
            elif t: ev.add(t)
    out.append({"rule": i["rule"], "event_types": sorted(ev)})
allev = sorted({e for r in out for e in r["event_types"]})
summary = {"rules_reading_fd_name_family": len(out), "event_types_union": allev,
           "rules_only_open_family": sum(set(r["event_types"]) <= {"open", "openat", "openat2", "creat", "open_by_handle_at"} and r["event_types"] != [] for r in out),
           "rules": out}
print(json.dumps(summary, indent=1))
