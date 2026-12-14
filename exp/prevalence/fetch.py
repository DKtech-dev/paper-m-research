"""Fetch the content of every public file returned by GitHub code search for "base_syscalls" (pages 1-5),
from raw.githubusercontent.com at the commit given in the search result. Stores blobs by blob sha in blobs/.
Only aggregate statistics are reported; repository names stay in this private artifact."""
import json, os, subprocess, time, urllib.parse
os.makedirs("blobs", exist_ok=True)
items = []
for p in range(1, 6):
    items += json.load(open(f"page{p}.json"))["items"]
meta = []
for i in items:
    ref = urllib.parse.parse_qs(urllib.parse.urlparse(i["url"]).query).get("ref", [""])[0]
    meta.append({"repo": i["repository"]["full_name"], "path": i["path"], "sha": i["sha"], "ref": ref,
                 "fork": i["repository"].get("fork"), "owner": i["repository"]["owner"]["login"]})
json.dump(meta, open("items.json", "w"), indent=0)
ok = 0
for m in meta:
    f = f"blobs/{m['sha']}"
    if not os.path.exists(f):
        url = "https://raw.githubusercontent.com/%s/%s/%s" % (m["repo"], m["ref"], urllib.parse.quote(m["path"]))
        r = subprocess.run(["curl", "-sSfL", "-o", f, url], capture_output=True)
        time.sleep(0.2)
    ok += os.path.exists(f)
print(len(meta), ok)
