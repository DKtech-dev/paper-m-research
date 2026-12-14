#!/usr/bin/env python3
"""Check 99 legacy assertions using raw records and stored summaries. See assurance/README.md for the current evidence map.
Usage: python3 -I journal/check_claims.py <repo_root> <laptop_unpacked_dir> <retest_unpacked_dir>
  laptop dir: contains vm-a/<build>/ and vm-b/<build>/ (from paperM_laptop_results_*.tar.gz)
  retest dir: contains ubuntu/ and debian/ (from review/evidence/{ubuntu,debian}.tgz)
Prints one line per claim: PASS/FAIL, claim id, stored expectation, computed."""
import gzip, json, sys, re
from pathlib import Path
from collections import Counter

ROOT, LAP, RT = map(Path, sys.argv[1:4])
sys.path.insert(0, str(ROOT / "exp" / "config")); sys.path.insert(0, str(ROOT / "exp" / "fcx2"))
sys.path.insert(0, str(ROOT / "linux"))
import score_config as sc
from score_fcx2 import load_falco
import credspec as cs
results = []
def claim(cid, expected, computed):
    results.append((cid, expected == computed, expected, computed))

def builds():
    yield "sandbox-6.18", ROOT / "exp/config/runs/r1"
    for vm in ("vm-a", "vm-b"):
        b = next((LAP / vm).iterdir())
        yield f"{vm}-{b.name.split('-',1)[1] if '-' in b.name else b.name}", b / "cfg_runs"

# --- 1. configuration predictions per build ------------------------------------------------------
table = {}
for name, d in builds():
    per_view = [0, 0]; counts_ok = True; drops = []
    for c in ["E0", "E1", "E2", "E3", "E4", "E5"]:
        r = sc.score_cfg(d / c)
        per_view[0] += r["grid_per_view_agreement"][0]; per_view[1] += r["grid_per_view_agreement"][1]
        counts_ok &= r["all_counts_match"]; drops.append(r["drops"])
        comp = r["comparison"]
        table[(name, c)] = {k: comp[k]["obs"][0] for k in ("uid_grid|post|id", "gid_grid|post|id", "uid_grid|post|capE", "uid_grid|post|capP", "N1x|post|capE", "F1|fd|fdname", "F2|fd|fdname", "F3|fd|fdname")}
    claim(f"{name}: per-view identity predictions matched", [53784, 53784], per_view)
    claim(f"{name}: all class counts match", True, counts_ok)
    claim(f"{name}: zero drops in E0-E5", [0] * 6, drops)
# Table 1 values (identical across builds)
T1 = {"uid_grid|post|id": [408, 408, 408, 452, 452, 1716], "gid_grid|post|id": [540, 540, 540, 648, 648, 1494],
      "uid_grid|post|capE": [1716] * 6, "uid_grid|post|capP": [980] * 6,
      "N1x|post|capE": [20, 20, 0, 20, 20, 20], "F1|fd|fdname": [0, 0, 0, 20, 0, 20],
      "F2|fd|fdname": [0, 0, 0, 20, 20, 20], "F3|fd|fdname": [0, 0, 0, 20, 0, 20]}
for name, _ in builds():
    for k, exp in T1.items():
        claim(f"{name}: Table1/Fig1 {k}", exp, [table[(name, c)][k] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]])

# --- 2. paired comparisons (grid identity views) --------------------------------------------------
def coherent_map(d):
    f, _, _ = load_falco(str(d / "falco.out.gz") if (d / "falco.out.gz").exists() else str(d / "falco.out"))
    m = {}
    for line in open(d / "grid_truth.tsv"):
        p = line.rstrip("\n").split("\t"); fam = p[0].split("_")[0]
        rec = f.get(f"{p[0]}_{p[1]}")
        m[(p[0], p[1])] = rec is not None and rec["gid" if fam == "gid" else "uid"] == int(p[3])
    return m
for name, d in builds():
    m = {c: coherent_map(d / c) for c in ("E0", "E3", "E5")}
    keys = m["E0"].keys()
    pair = [sum(m["E0"][k] and m["E3"][k] for k in keys), sum(m["E0"][k] and not m["E3"][k] for k in keys),
            sum(not m["E0"][k] and m["E3"][k] for k in keys), sum(not m["E0"][k] and not m["E3"][k] for k in keys)]
    claim(f"{name}: paired E0/E3 [both, E0 only, E3 only, neither]", [7672, 344, 192, 756], pair)
    g0 = [sum(not m["E5"][k] and m["E0"][k] for k in keys), sum(m["E5"][k] and not m["E0"][k] for k in keys)]
    g3 = [sum(not m["E5"][k] and m["E3"][k] for k in keys), sum(m["E5"][k] and not m["E3"][k] for k in keys)]
    claim(f"{name}: E5->E0 [corrected, broken]", [5610, 360], g0)
    claim(f"{name}: E5->E3 [corrected, broken]", [5486, 388], g3)

# --- 3. addenda and remedy (sandbox) ---------------------------------------------------------------
def fd2(d):
    al = {}
    fh = gzip.open(d / "falco.out.gz", "rt") if (d / "falco.out.gz").exists() else open(d / "falco.out")
    for line in fh:
        if '"rule":"fcx2 fd probe"' in line:
            f = json.loads(line)["output_fields"]; al.setdefault(int(f["thread.tid"]), []).append(f["fd.name"])
    res = Counter()
    for line in open(d / "fd2_truth.tsv"):
        tag, _, num, path, pid = line.rstrip("\n").split("\t"); cls = tag[:2]; names = al.get(int(pid), [])
        bad = (not names) or (any(n != path for n in names) if cls == "F4" else any(n in ("", "<NA>") for n in names))
        res[cls] += int(bad)
    return [res["F4"], res["F5"]]
claim("addendum1 F4,F5 incoherent per E0..E5", [[0, 0]] * 3 + [[20, 20]] * 3,
      [fd2(ROOT / "exp/config/runs/a1" / c) for c in ["E0", "E1", "E2", "E3", "E4", "E5"]])
sc.PRED = json.load(open(ROOT / "exp/config/PREDICTIONS_E6.json"))["predictions"]
views = json.load(gzip.open(ROOT / "exp/config/PREDICTIONS_CONFIG_VIEWS.json.gz"))
sc.VIEWS = {("E6|" + k.split("|", 1)[1]): v for k, v in views.items() if k.startswith("E0|")}
r6 = sc.score_cfg(ROOT / "exp/config/runs/rm/E6")
claim("E6 remedy: all counts match, per-view", [True, [8964, 8964]], [r6["all_counts_match"], r6["grid_per_view_agreement"]])
claim("E6 remedy: N1x caps / F1 / F2 / F3 incoherent", [0, 0, 0, 0],
      [r6["comparison"][k]["obs"][0] for k in ("N1x|post|capE", "F1|fd|fdname", "F2|fd|fdname", "F3|fd|fdname")])
claim("E6 remedy: F4/F5", [0, 0], fd2(ROOT / "exp/config/runs/rmfd/E6"))

# --- 4. Tetragon (both guests) --------------------------------------------------------------------
X = json.load(open(ROOT / "laptop/PREDICTIONS_XMON.json"))
import subprocess
for vm in ("vm-a", "vm-b"):
    b = next((LAP / vm).iterdir())
    out = subprocess.run([sys.executable, "-I", str(ROOT / "laptop/monitors/score_tetragon.py"), str(b / "tetragon.json"),
                          str(b / "tg_grid_truth.tsv")], capture_output=True, text=True).stdout
    d = json.loads(out); ok = 0
    for fam, names in (("uid", ("uid", "euid", "suid")), ("gid", ("gid", "egid", "sgid"))):
        for view in ("mid", "post"):
            for nm, key in zip(names, ("ruid_or_rgid", "euid_or_egid", "suid_or_sgid")):
                ok += d.get(f"{fam}_{view}_{nm}_inc") == X[f"tetragon|{fam}_grid|{view}|{key}"][0]
    for view in ("mid", "post"):
        for f in ("capE", "capP"):
            ok += d.get(f"uid_{view}_{f}_inc") == X[f"tetragon|uid_grid|{view}|{f}"][0]
    claim(f"{vm}: Tetragon aggregate predictions matched / missing views", [16, 0], [ok, d.get("MISSING", 0)])

# --- 5. Tracee retest (both guests) -----------------------------------------------------------------
for g in ("ubuntu", "debian"):
    ev = {}
    for line in open(RT / g / "events.json"):
        try: e = json.loads(line)
        except ValueError: continue
        pn = next((a.get("value") for a in e.get("args", []) if a.get("name") == "pathname"), None)
        if pn and "/tmp/fcx/m_" in pn: ev[pn.split("/tmp/fcx/m_", 1)[1]] = e.get("userId")
    n = eq_real = d_eff_mid = d_eff_post = 0
    for line in open(RT / g / "tr.tsv"):
        p = line.rstrip("\n").split("\t")
        if not p[0].startswith("uid"): continue
        u = ev.get(f"{p[0]}_{p[1]}"); n += 1
        if u is None: continue
        eq_real += int(u) == int(p[2])
        if int(u) != int(p[3]): d_eff_mid += p[1] == "mid"; d_eff_post += p[1] == "post"
    claim(f"{g}: Tracee uid-family records equal real UID; differ from effective mid/post", [4482, 4482, 1494, 1300],
          [n, eq_real, d_eff_mid, d_eff_post])

# --- 6. versions (both guests) ----------------------------------------------------------------------
for vm in ("vm-a", "vm-b"):
    b = next((LAP / vm).iterdir())
    for ver, exp in (("0.40.0", [158, 270]), ("0.43.0", [408, 540]), ("0.44.1", [408, 540])):
        c = json.load(open(b / f"version_{ver}.score.json"))["counts"]
        claim(f"{vm}: Falco {ver} uid/gid post mismatches", exp, [c.get("uid_post_uid_incoherent"), c.get("gid_post_gid_incoherent")])

# --- 7. audit complete run (vm-b) -------------------------------------------------------------------
b = next((LAP / "vm-b").iterdir())
txt = (b / "audit_score.txt").read_text()
claim("vm-b: audit views present / incoherent keys", [8964, 0],
      [int(re.search(r"'views': (\d+)", txt).group(1)) - int((re.search(r"'MISSING': (\d+)", txt) or [0, 0])[1] if "MISSING" in txt else 0),
       len(re.findall(r"_incoherent", txt))])

# --- 8. PREREG-V version test and cost (session 5) ------------------------------------------------
V = ROOT / "laptop/versions/runs"
def vs(name): return json.load(open(V / name / "score.json"))
r = vs("rep0.42.0"); claim("PREREG-V 0.42.0 valid run: agree/views/drops/post", [8964, 8964, 0, {"uid": 408, "gid": 540}],
                           [r["agree_with_prediction"], r["views"], r["drops"], r["post_incoherent"]])
claim("PREREG-V 0.41.3 attempts 1-2 agree all views, drops >0", [[8964, True], [8964, True]],
      [[vs(n)["agree_with_prediction"], vs(n)["drops"] > 0] for n in ("ver0.41.3_attempt1", "rep0.41.3_attempt2")])
r3 = vs("rep0.41.3_attempt3"); claim("PREREG-V 0.41.3 attempt 3 missing/mismatches", [32, 3], [r3["missing"], r3["mismatches"]])
rows = [l.split("\t") for l in open(ROOT / "exp/cost/cost.tsv").read().split("\n") if l]
import statistics
med = {c: statistics.median(int(r[2]) for r in rows if r[1] == c) for c in ("E0", "E3", "E6")}
wall = [float(r[3]) for r in rows]
claim("cost: median Falco CPU s E6/E0/E3; wall range", [0.14, 0.13, 0.11, 2.15, 2.46],
      [med["E6"] / 100, med["E0"] / 100, med["E3"] / 100, min(wall), max(wall)])

# --- 9. referee-driven additions: class table, census, dry runs, model, shell, audit, rules ----------
CL = ["K1|post|capE", "K1|post|uid", "K2|post|uid", "K3|k3|uid", "P1|p1|capE", "P1|p1|uid", "X1|x1|capE", "X1|x1|uid",
      "N1x|post|capE", "N1x|post|capP", "F0|fd|fdname", "K1|post|capP", "K2|post|capE", "K3|k3|capE",
      "uid_grid|mid|id", "gid_grid|mid|id", "uid_grid|mid|capE", "uid_grid|mid|capP", "uid_grid|post|id", "gid_grid|post|id", "uid_grid|post|capE", "uid_grid|post|capP"]
r1 = ROOT / "exp/config/runs/r1"
_P6, _V6 = sc.PRED, sc.VIEWS
sc.PRED = json.load(open(ROOT / "exp/config/PREDICTIONS_CONFIG.json")); sc.VIEWS = views
cls_obs = {c: {k: sc.score_cfg(r1 / c)["comparison"][k]["obs"] for k in CL} for c in ["E0", "E1", "E2", "E3", "E4", "E5"]}
sc.PRED, sc.VIEWS = _P6, _V6
cls_obs["E6"] = {k: r6["comparison"][k]["obs"] for k in CL}
EXP_CLS = {"K1|post|capE": [20] * 7, "K1|post|uid": [0, 0, 0, 0, 0, 20, 0], "K2|post|uid": [0, 0, 0, 0, 0, 20, 0],
           "K3|k3|uid": [0, 0, 0, 0, 0, 20, 0], "P1|p1|capE": [20] * 7, "P1|p1|uid": [0] * 7, "X1|x1|capE": [0] * 7,
           "X1|x1|uid": [0] * 7, "N1x|post|capE": [20, 20, 0, 20, 20, 20, 0], "N1x|post|capP": [20, 20, 0, 20, 20, 20, 0],
           "F0|fd|fdname": [0] * 7, "K1|post|capP": [0] * 7, "K2|post|capE": [0] * 7, "K3|k3|capE": [0] * 7}
EXP_GRID = {"uid_grid|mid|capE": [1494] * 7, "uid_grid|mid|capP": [664] * 7, "uid_grid|mid|id": [0, 0, 0, 0, 0, 1494, 0], "gid_grid|mid|id": [0, 0, 0, 0, 0, 1494, 0],
            "uid_grid|post|id": [408, 408, 408, 452, 452, 1716, 408], "gid_grid|post|id": [540, 540, 540, 648, 648, 1494, 540],
            "uid_grid|post|capE": [1716] * 7, "uid_grid|post|capP": [980] * 7}
for k, e in EXP_GRID.items():
    claim(f"Table 1 grid {k} E0..E6 (sandbox)", [[v, 2241] for v in e], [cls_obs[c][k] for c in ["E0", "E1", "E2", "E3", "E4", "E5", "E6"]])
for k, e in EXP_CLS.items():
    claim(f"Table 3 class {k} E0..E6 (sandbox)", [[v, 20] for v in e], [cls_obs[c][k] for c in ["E0", "E1", "E2", "E3", "E4", "E5", "E6"]])
cen = json.load(open(ROOT / "exp/config/census.json"))
rep = set(cen["not_captured_by_config"]["rep"])
claim("census: dispatch cases / state-writing live syscall events", [90, 50],
      [cen["n_dispatch_cases"], cen["n_state_writing_live_syscall_events"]])
claim("census: repair starves syscalls / distinct handlers / also starved by default",
      [32, 16, 5], [len(rep), len({r["handler"] for r in cen["rows"] if r["syscall"] in rep}),
                    len(rep & set(cen["not_captured_by_config"]["def"]))])
def dry(c):
    t = open(ROOT / f"exp/config/dry_{c}.log").read()
    m = re.findall(r"\((\d+)\) syscalls selected in total \(final set\): (.*)", t)[-1]
    return {x.strip() for x in m[1].split(",")}
D = {c: dry(c) for c in ["E0", "E1", "E2", "E3", "E4", "E5", "E6", "E7"]}
claim("dry run: selected sizes E0..E7", [66, 73, 86, 23, 38, 12, 58, 7], [len(D[c]) for c in sorted(D)])
claim("E6 extra labels beyond repair+census / repair starves with default rules", [["bind", "getsockopt", "socket"], 29],
      [sorted(D["E6"] - D["E3"] - set(open(ROOT / "exp/config/remedy_E6_syscalls.txt").read().split())),
       len(cen["not_captured_by_config"]["rep_def"])])
claim("dry run: E3 minus E0 / E5 subset of E0 and of E3", [["setpgid"], True, True],
      [sorted(D["E3"] - D["E0"]), D["E5"] <= D["E0"], D["E5"] <= D["E3"]])
byv = {}
for k, v in views.items():
    e, vv = k.split("|", 1); byv.setdefault(vv, {})[e] = v
claim("predictions: views / identical in all configs / E0 vs E3 differ", [8964, 2306, 536],
      [len(byv), sum(len(set(map(str, d.values()))) == 1 for d in byv.values()),
       sum(str(d["E0"]) != str(d["E3"]) for d in byv.values())])
sa = json.load(open(ROOT / "linux/spec_analysis.json"))
claim("spec: validated transitions / general-process cap_prm observability-limited", [4536, 190],
      [sa["validation"]["n"], sa["analysis"]["G"]["counts"].get("post_uid_capP_notGC_observability")])
M = ROOT / "model"
mv = [json.load(open(M / f)) for f in ("OUTPUT_check_v3_seed20261214_L3.json", "OUTPUT_check_v3_seed7_L4.json")]
mc = [json.load(open(M / f)) for f in ("OUTPUT_check_config_seed20261215_L4.json", "OUTPUT_check_config_seed77_L3.json",
                                        "OUTPUT_check_config_seed4242_L3_flips.json")]
claim("model: recursive-estimate histories / config field-views / failures", [471372, 2009176, 0],
      [sum(d["random"]["chk_lemma_recursive_estimator"] for d in mv), sum(d["counts"]["field_views"] for d in mc),
       sum(len(d["FAILURES"]) for d in mc)])
claim("model: observed flips / not certificates", [18217, 6693],
      [mc[2]["counts"]["actual_coherent_less_incoherent_more"], mc[2]["counts"]["actual_flip_NOT_certificate"]])
claim("model: GC lost with more capture (fixed monitor) witnesses, three runs", 10773,
      sum(d["counts"]["C2_fixed_monitor_GC_lost_with_more_capture"] for d in mc))
zt = (M / "OUTPUT_z3_proofs.txt").read_text() + (M / "OUTPUT_z3_config.txt").read_text()
claim("SMT: lemmas proved / controls not provable / CE suite", [12, 4, "25/25"],
      [len(re.findall(r"^PROVED", zt, re.M)), len(re.findall(r"^NOT PROVED .*control", zt, re.M)),
       re.search(r"(\d+/\d+) assertions passed", (M / "OUTPUT_ce_suite.txt").read_text()).group(1)])
sh = subprocess.run([sys.executable, "-I", str(ROOT / "exp/shell/score_shell.py"), str(ROOT / "exp/shell/runs/s1")],
                    capture_output=True, text=True).stdout
shj = json.loads(sh[:sh.rindex("}") + 1])
claim("PREREG-S: all configs valid, 15 cells match", [True, 15],
      [all(v["valid"] for v in shj.values()), sum(v["incoherent_of_n"][k] == v["predicted"][k] for v in shj.values() for k in ("R0", "R1", "R2"))])
claim("PREREG-S: R1/R2 incoherent E0,E3,E4,E5,E6", [[0, 0], [20, 20], [0, 0], [20, 20], [0, 0]],
      [[shj[c]["incoherent_of_n"]["R1"][0], shj[c]["incoherent_of_n"]["R2"][0]] for c in ("E0", "E3", "E4", "E5", "E6")])
au = [(ROOT / f"exp/audit/score_r{i}.txt").read_text() for i in (1, 2, 3)]
claim("audit sandbox: per run uid+gid field comparisons / incoherent keys", [[36416, 0]] * 3,
      [[int(re.search(r"'gid_fieldviews': (\d+)", t).group(1)) + int(re.search(r"'uid_fieldviews': (\d+)", t).group(1)),
        len(re.findall(r"incoherent", t))] for t in au])
rf = json.load(open(ROOT / "exp/config/rule_fields_default.json"))
claim("default rules: total / condition reads affected family / fd.name in condition", [25, 11, 8],
      [rf["rules_total"], rf["rules_reading_sensitive_field_in_condition"], rf["by_family_in_condition"]["fd_name"]])
claim("Tetragon predicted post euid/ruid/suid, mid, gid", [1716, 1564, 1546, 1494, 1494],
      [X["tetragon|uid_grid|post|euid_or_egid"][0], X["tetragon|uid_grid|post|ruid_or_rgid"][0],
       X["tetragon|uid_grid|post|suid_or_sgid"][0], X["tetragon|uid_grid|mid|euid_or_egid"][0],
       X["tetragon|gid_grid|post|euid_or_egid"][0]])
# Figure 1 data written from the raw-record tables above (make_fig1.py reads it)
FIG = {"uid": [table[("sandbox-6.18", c)]["uid_grid|post|id"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["uid_grid|post|id"]["obs"][0]],
       "gid": [table[("sandbox-6.18", c)]["gid_grid|post|id"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["gid_grid|post|id"]["obs"][0]],
       "capE": [table[("sandbox-6.18", c)]["uid_grid|post|capE"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["uid_grid|post|capE"]["obs"][0]],
       "unshare": [cls_obs[c]["N1x|post|capE"][0] for c in ["E0", "E1", "E2", "E3", "E4", "E5", "E6"]],
       "dup2": [table[("sandbox-6.18", c)]["F1|fd|fdname"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["F1|fd|fdname"]["obs"][0]],
       "dup": [table[("sandbox-6.18", c)]["F3|fd|fdname"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["F3|fd|fdname"]["obs"][0]],
       "fcntl": [table[("sandbox-6.18", c)]["F2|fd|fdname"] for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [r6["comparison"]["F2|fd|fdname"]["obs"][0]],
       "creat_memfd": [fd2(ROOT / "exp/config/runs/a1" / c) for c in ["E0", "E1", "E2", "E3", "E4", "E5"]] + [fd2(ROOT / "exp/config/runs/rmfd/E6")]}
json.dump(FIG, open(ROOT / "journal/fig/fig1_data.json", "w"), indent=1)

fails = [r for r in results if not r[1]]
for cid, ok, e, c in results:
    print(("PASS " if ok else "FAIL ") + cid + (f"  expected={e} computed={c}" if not ok else ""))
print(f"\n{len(results) - len(fails)}/{len(results)} claims reproduced from raw records")
