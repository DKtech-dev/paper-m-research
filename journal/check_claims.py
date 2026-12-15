#!/usr/bin/env python3
"""Check 182 assertions (99 legacy + real-program, census, prevalence, cost, paired, and capture-synthesis checks) against raw records and stored summaries. See assurance/README.md for the current evidence map.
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

# --- 10. real workloads (PREREG-W, PREREG-W2, PREREG-E8), longitudinal census, prevalence, COST2 ----------
import importlib, os as _os, statistics as _st
RW = ROOT / "exp/realwl"; sys.path.insert(0, str(RW))
import fdsim as _v1, fdsim_v2 as _v2, score_realwl as _sr
W1 = ["build", "git", "shell", "archive", "python", "text"]; W2 = ["fileops", "perl", "edit", "makerec", "zip"]
def _score(run, cfg, ws, model):
    _sr.fdsim = model
    return _sr.score(str(RW / "runs" / run), cfg, ws)
def _nc(v): return v["obs"].get("stale", 0) + v["obs"].get("unknown", 0)
RWT = {}
for run in ("r1", "r2"):
    for E in ("E0", "E3", "E4", "E6"):
        r = _score(run, E, W1, _v1); RWT[("W", run, E)] = r
        claim(f"PREREG-W {run} {E}: valid (0 drops, all closes joined)", [0, 0],
              [r["drops"], sum(v["missing"] for v in r["workloads"].values())])
P1 = json.load(open(RW / "PREDICTIONS_REALWL.json"))
_cells = [(E, w, v) for E in ("E0", "E3", "E4", "E6") for w, v in RWT[("W", "r1", E)]["workloads"].items()]
claim("PREREG-W r1: H1 (>=99%) met in 20 of 24 cells, exact in 18; cells failing H1", [20, 18, ["E3|archive", "E3|git", "E4|archive", "E4|git"]],
      [sum(v["agree_rate"] >= 0.99 for E, w, v in _cells), sum(v["agree"] == v["confirmatory"] for E, w, v in _cells),
       sorted(f"{E}|{w}" for E, w, v in _cells if v["agree_rate"] < 0.99)])
claim("PREREG-W r1 vs r2: identical non-correct counts in all 24 cells", True,
      all(_nc(RWT[("W", "r1", E)]["workloads"][w]) == _nc(RWT[("W", "r2", E)]["workloads"][w]) for E in ("E0", "E3", "E4", "E6") for w in W1))
claim("PREREG-W r1 non-correct per workload E3", [37, 89, 86, 50, 18, 31], [_nc(RWT[("W", "r1", "E3")]["workloads"][w]) for w in W1])
claim("PREREG-W r1 non-correct per workload E4", [29, 78, 67, 15, 9, 8], [_nc(RWT[("W", "r1", "E4")]["workloads"][w]) for w in W1])
claim("PREREG-W r1 non-correct E0 and E6 (all workloads)", [0, 0], [sum(_nc(v) for v in RWT[("W", "r1", E)]["workloads"].values()) for E in ("E0", "E6")])
claim("PREREG-W v1 min agreement among failing cells (git/archive)", [0.9394, 0.9866],
      [RWT[("W", "r1", "E3")]["workloads"]["git"]["agree_rate"], RWT[("W", "r1", "E3")]["workloads"]["archive"]["agree_rate"]])
v2all = [_score(run, E, W1, _v2) for run in ("r1", "r2") for E in ("E0", "E3", "E4", "E6")]
claim("post hoc v2 on PREREG-W: agree / confirmatory (both runs, all cells)", [13796, 13796],
      [sum(v["agree"] for r in v2all for v in r["workloads"].values()), sum(v["confirmatory"] for r in v2all for v in r["workloads"].values())])
W2T = {}
for run in ("w2r1", "w2r2"):
    for E in ("E0", "E3", "E4", "E6"):
        W2T[(run, E)] = (_score(run, E, W2, _v2), _score(run, E, W2, _v1))
claim("PREREG-W2: valid runs (drops, missing) all zero", True,
      all(a["drops"] == 0 and sum(v["missing"] for v in a["workloads"].values()) == 0 for a, b in W2T.values()))
claim("PREREG-W2: v2 exact in all 40 cells", 40, sum(v["agree"] == v["confirmatory"] for a, b in W2T.values() for v in a["workloads"].values()))
P2 = json.load(open(RW / "PREDICTIONS_REALWL2.json"))
claim("PREREG-W2: observed non-correct equals pre-registered counts in all 40 cells", True,
      all(_nc(a["workloads"][w]) == P2[f"{E}|{w}"]["stale"] + P2[f"{E}|{w}"]["unknown"] for (run, E), (a, b) in W2T.items() for w in W2))
claim("PREREG-W2: v1 agreement in fileops/makerec/zip under E3 (H4')", [226, 105, 131],
      [W2T[("w2r1", "E3")][1]["workloads"][w]["agree"] for w in ("fileops", "makerec", "zip")])
claim("PREREG-W2 r1 non-correct E3 / E4 per workload", [[70, 19, 40, 30, 33], [45, 10, 9, 22, 14]],
      [[_nc(W2T[("w2r1", E)][0]["workloads"][w]) for w in W2] for E in ("E3", "E4")])
E8 = [_score("e8r1", "E8", W1, _v2), _score("e8w2r1", "E8", W2, _v2), _score("e8r2", "E8", W1, _v2), _score("e8w2r2", "E8", W2, _v2)]
claim("PREREG-E8: 22 cells, 0 non-correct, all exact, 0 drops", [22, 0, 22, 0],
      [sum(len(r["workloads"]) for r in E8), sum(_nc(v) for r in E8 for v in r["workloads"].values()),
       sum(v["agree"] == v["confirmatory"] for r in E8 for v in r["workloads"].values()), sum(r["drops"] for r in E8)])
tot = {E: [sum(_nc(v) for v in RWT[("W", "r1", E)]["workloads"].values()) + sum(_nc(v) for v in W2T[("w2r1", E)][0]["workloads"].values()),
           sum(v["confirmatory"] for v in RWT[("W", "r1", E)]["workloads"].values()) + sum(v["confirmatory"] for v in W2T[("w2r1", E)][0]["workloads"].values())]
       for E in ("E0", "E3", "E4", "E6")}
claim("11 workloads, run 1: non-correct / confirmatory for E0,E3,E4,E6", [[0, 2411], [503, 2459], [306, 2485], [0, 2485]], [tot[E] for E in ("E0", "E3", "E4", "E6")])
import attribute as _attr
cap4 = set(json.load(open(RW / "capture_E4.json"))); att = sum((_attr.attribute(str(RW / "runs/r1/E4" / (w + ".strace")), cap4) for w in W1), Counter())
claim("attribution E4 r1 (fcntl F_DUPFD, F_DUPFD_CLOEXEC, dirfd, stale dup2, creat)", [112, 37, 32, 24, 1],
      [att[("unknown", "fcntl(F_DUPFD) (uncaptured)")], att[("unknown", "fcntl(F_DUPFD_CLOEXEC) (uncaptured)")],
       att[("stale", "openat relative to unknown dirfd")], att[("stale", "dup2")], att[("unknown", "creat (uncaptured)")]])
FIG2 = {"workloads": W1 + W2, "E3": [[_nc(RWT[("W", "r1", "E3")]["workloads"][w]), RWT[("W", "r1", "E3")]["workloads"][w]["confirmatory"]] for w in W1] +
        [[_nc(W2T[("w2r1", "E3")][0]["workloads"][w]), W2T[("w2r1", "E3")][0]["workloads"][w]["confirmatory"]] for w in W2],
        "E4": [[_nc(RWT[("W", "r1", "E4")]["workloads"][w]), RWT[("W", "r1", "E4")]["workloads"][w]["confirmatory"]] for w in W1] +
        [[_nc(W2T[("w2r1", "E4")][0]["workloads"][w]), W2T[("w2r1", "E4")][0]["workloads"][w]["confirmatory"]] for w in W2]}
_figdir = Path(__file__).resolve().parent / "fig"
json.dump(FIG2, open(_figdir / "fig2_data.json", "w"), indent=1)
json.dump(FIG, open(_figdir / "fig1_data.json", "w"), indent=1)
CL = json.load(open(ROOT / "exp/census_long/census_long.json"))
claim("longitudinal census: releases / repair+default selected size constant 38 since 0.36.2", [11, True],
      [len(CL), all(v["sizes"]["rep_def"] == 38 for k, v in CL.items() if k != "0.35.1")])
claim("longitudinal census: fcntl uncaptured under repair+default in every release", True, all("fcntl" in v["uncaptured"]["rep_def"] for v in CL.values()))
claim("longitudinal census: setreuid first state-writing (and uncaptured under repair) in 0.39.2", ["0.39.2"],
      [k for k in CL if "setreuid" in CL[k]["uncaptured"]["rep_def"]][:1])
claim("longitudinal census: state-writing live syscall events 0.35.1 -> 0.45.2", [45, 50], [CL["0.35.1"]["n_state_writing"], CL["0.45.2"]["n_state_writing"]])
PV = json.load(open(ROOT / "exp/prevalence/summary.json"))
claim("public configs: results / non-vendor repos / with YAML block / repair true / custom_set w/o repair / text-only repair",
      [479, 215, 78, 7, 1, 2], [PV["search_results"], PV["repositories_non_vendor"], PV["repositories_with_yaml_base_syscalls_block"],
                                PV["repos_repair_true"], PV["repos_custom_set_without_repair"], PV["repos_repair_true_text_only"]])
c2 = [l.split("\t") for l in open(ROOT / "exp/cost2/cost2.tsv").read().split("\n") if l]
med = {c: _st.median(int(r[2]) for r in c2 if r[1] == c) for c in ("E1", "E4", "E8")}
d84 = _st.median(int([r for r in c2 if r[0] == k and r[1] == "E8"][0][2]) - int([r for r in c2 if r[0] == k and r[1] == "E4"][0][2]) for k in map(str, range(1, 9)))
claim("COST2 medians E1/E4/E8 (ticks) and paired E8-E4 median", [73.0, 66.5, 73.5, 2.5], [med["E1"], med["E4"], med["E8"], d84])
claim("percentages: E3 20.5, E4 12.3, min program E4 4.8 (edit), max E3 42.0 (shell), max E4 32.7", [20.5, 12.3, 4.8, 42.0, 32.7],
      [round(100 * 503 / 2459, 1), round(100 * 306 / 2485, 1),
       round(100 * min(a / b for a, b in FIG2["E4"]), 1), round(100 * max(a / b for a, b in FIG2["E3"]), 1), round(100 * max(a / b for a, b in FIG2["E4"]), 1)])
claim("COST2: repair saving vs default ~9% and no-monitor wall range", [8.9, 6.21, 7.27],
      [round(100 * (med["E1"] - med["E4"]) / med["E1"], 1), min(float(r[3]) for r in c2 if r[1] == "none"), max(float(r[3]) for r in c2 if r[1] == "none")])
claim("attribution E4 r1 total non-correct (six programs)", 206, sum(att.values()))
# --- 11. paired reference sensitivity (independent recomputation from raw Falco records) -------------------
_tr = defaultdict(dict) if "defaultdict" in dir() else None
from collections import defaultdict as _dd
_tr = _dd(dict)
for line in open(ROOT / "exp/config/runs/r1/E1/grid_truth.tsv"):
    q = line.rstrip("\n").split("\t"); _tr[q[0]][q[1]] = q
_A, _, _ = load_falco(str(ROOT / "exp/config/runs/r1/E1/falco.out.gz")); _B, _, _ = load_falco(str(ROOT / "exp/config/runs/r1/E4/falco.out.gz"))
_g = _dd(Counter); _n = Counter(); _seq = []
for k, v in _tr.items():
    fld = "gid" if k.startswith("gid") else "uid"
    failed = v["post"][7] != "0"; changed = (not failed) and v["mid"][3] != v["post"][3]
    grp = "failed" if failed else ("changed" if changed else "unchanged"); _n[grp] += 1
    sv = {t: sum((_A[f"{k}_{vw}"][fld] == int(v[vw][ti])) - (_B[f"{k}_{vw}"][fld] == int(v[vw][ti])) for vw in ("mid", "post"))
          for ti, t in ((2, "real"), (3, "eff"), (4, "saved"))}
    for t in sv: _g[grp][t] += sv[t]
    _seq.append(sv)
claim("paired E1-E4: sequences changed/unchanged/failed", [1824, 1942, 716], [_n["changed"], _n["unchanged"], _n["failed"]])
claim("paired E1-E4 margins real/eff/saved: changed, unchanged, all", [[0, 344, 308], [-72, -192, -156], [-72, 152, 152]],
      [[_g["changed"][t] for t in ("real", "eff", "saved")], [_g["unchanged"][t] for t in ("real", "eff", "saved")],
       [sum(_g[x][t] for x in _g) for t in ("real", "eff", "saved")]])
claim("paired E1-E4 range with per-sequence coordinate", [-228, 284], [sum(min(s.values()) for s in _seq), sum(max(s.values()) for s in _seq)])
_ia = _ib = 0
for k, v in _tr.items():
    fld = "gid" if k.startswith("gid") else "uid"
    for vw in ("mid", "post"):
        xs = [int(v[vw][i]) for i in (2, 3, 4)]; a = _A[f"{k}_{vw}"][fld]; b = _B[f"{k}_{vw}"][fld]
        _ia += all(a == x and b != x for x in xs); _ib += all(b == x and a != x for x in xs)
claim("paired E1-E4 invariant one-sided agreements", [96, 60], [_ia, _ib])
_drops = sorted((s["eff"] - min(s.values()) for s in _seq), reverse=True); _lead = sum(s["eff"] for s in _seq); _m = _acc = 0
while _acc < _lead: _acc += _drops[_m]; _m += 1
claim("paired E1-E4 conventions to erase lead / successful sequences / changed share %", [76, 3766, 48.43],
      [_m, _n["changed"] + _n["unchanged"], round(100 * _n["changed"] / (_n["changed"] + _n["unchanged"]), 2)])

# --- 12. PREREG-W3: clean, same-run-paired real-program study ------------------------------------------
W3D = ROOT / "exp/realwl3"; sys.path.insert(0, str(W3D))
import score3 as _s3, fdsim3 as _f3
W3P = _s3.PROGS
W3 = {r: _s3.score(str(W3D / "runs" / r), W3P) for r in ("r1", "r2")}
claim("W3: 0 drops in all 4 instances, both runs; no missing close/open joins", True,
      all(v == 0 for r in W3.values() for v in r["drops"].values()) and
      all(x["close_missing"] == 0 and x["opens_missing"] == 0 for r in W3.values() for p in r["programs"].values() for c, x in p.items() if c.startswith("E")))
claim("W3: model exact (closes) in all 60 cells per run", [60, 60],
      [sum(x["agree"] == x["confirmatory"] for p in W3[r]["programs"].values() for c, x in p.items() if c.startswith("E")) for r in ("r1", "r2")])
claim("W3: open predictions exact in all cells", True,
      all(all(k.split("->")[0] == k.split("->")[1] for k in x["open_confusion"]) for r in W3.values() for p in r["programs"].values() for c, x in p.items() if c.startswith("E")))
def _w3tot(r, c, key): return sum(W3[r]["programs"][p][c]["obs"].get(key, 0) for p in W3P)
claim("W3 r1 totals: confirmatory; E1, E3 (stale, unknown), E4 (stale, unknown), E8 non-correct", [6721, 0, [42, 174], [8, 95], 0],
      [sum(W3["r1"]["programs"][p]["E1"]["confirmatory"] for p in W3P), _w3tot("r1", "E1", "stale") + _w3tot("r1", "E1", "unknown"),
       [_w3tot("r1", "E3", "stale"), _w3tot("r1", "E3", "unknown")], [_w3tot("r1", "E4", "stale"), _w3tot("r1", "E4", "unknown")],
       _w3tot("r1", "E8", "stale") + _w3tot("r1", "E8", "unknown")])
claim("W3 r1 rates E3 / E4 / E4-shell (%)", [3.21, 1.53, 38], [round(100 * (_w3tot("r1", "E3", "stale") + _w3tot("r1", "E3", "unknown")) / 6721, 2), round(100 * (_w3tot("r1", "E4", "stale") + _w3tot("r1", "E4", "unknown")) / 6721, 2), round(100 * sum(W3["r1"]["programs"]["shell"]["E4"]["obs"].get(k, 0) for k in ("stale", "unknown")) / W3["r1"]["programs"]["shell"]["E4"]["confirmatory"])])
claim("W3 r2 reproduces r1 non-correct counts in every cell", True,
      all(sum(W3["r1"]["programs"][p][c]["obs"].get(k, 0) for k in ("stale", "unknown")) == sum(W3["r2"]["programs"][p][c]["obs"].get(k, 0) for k in ("stale", "unknown"))
          for p in W3P for c in ("E1", "E3", "E4", "E8")))
P3 = json.load(open(W3D / "PREDICTIONS_W3.json"))
claim("W3: observed non-correct equals pre-registered counts in every cell (r1)", True,
      all(sum(W3["r1"]["programs"][p][c]["obs"].get(k, 0) for k in ("stale", "unknown")) == P3[f"{c}|{p}"]["close"]["stale"] + P3[f"{c}|{p}"]["close"]["unknown"] for p in W3P for c in ("E1", "E3", "E4", "E8")))
claim("W3 r1 E4 shell / fileops / venv non-correct and confirmatory", [[59, 157], [20, 148], [11, 2809]],
      [[sum(W3["r1"]["programs"][p]["E4"]["obs"].get(k, 0) for k in ("stale", "unknown")), W3["r1"]["programs"][p]["E4"]["confirmatory"]] for p in ("shell", "fileops", "venv")])
claim("W3 r1 malformed opens E3/E4/E1/E8 (fileops only)", [6, 6, 0, 0],
      [sum(v for p in W3P for k, v in W3["r1"]["programs"][p][c]["open_confusion"].items() if k.endswith("->malformed")) for c in ("E3", "E4", "E1", "E8")])
claim("W3 r1 pairing E1|E4: correct|correct, correct|stale, correct|unknown, other", [6618, 8, 95, 0],
      [sum(W3["r1"]["programs"][p]["pair_E1_E4"].get(k, 0) for p in W3P) for k in ("correct|correct", "correct|stale", "correct|unknown")] +
      [sum(v for p in W3P for k, v in W3["r1"]["programs"][p]["pair_E1_E4"].items() if not k.startswith("correct|"))])
claim("W3 r1 baselines: B agree E4 / E3; A agree E4", [6713, 6677, 6618],
      [sum(W3["r1"]["programs"][p]["E4"]["baseline_captured_binder_agree"] for p in W3P), sum(W3["r1"]["programs"][p]["E3"]["baseline_captured_binder_agree"] for p in W3P),
       sum(W3["r1"]["programs"][p]["E4"]["baseline_all_correct_agree"] for p in W3P)])
claim("W3 r1 abstain counterfactual stale: E4, E3", [0, 36],
      [sum(W3["r1"]["programs"][p][c]["abstain_counterfactual"].get("stale", 0) for p in W3P) for c in ("E4", "E3")])
_e4 = set(json.load(open(W3D / "capture_E4.json")))
def _cf(cap):
    t = Counter(); om = 0
    for p in W3P:
        ops = []; ss = _f3.summarize(_f3.simulate(str(W3D / "runs/r1" / (p + ".strace")), cap, opens=ops)); t.update(ss)
        om += sum(1 for o in ops if o["pred"] == "malformed" and _f3.is_fs(o["truth"]))
    return [t["stale"] + t["unknown"], om]
claim("W3 counterfactual non-correct/malformed: E4+fcntl, E4+creat", [[1, 0], [102, 6]], [_cf(_e4 | {"fcntl"}), _cf(_e4 | {"creat"})])
att3 = sum((_attr.attribute(str(W3D / "runs/r1" / (p + ".strace")), cap4) for p in W3P), Counter())
claim("W3 attribution E4: fcntl direct, dirfd, stale dup2, creat", [94, 6, 2, 1],
      [att3[("unknown", "fcntl(F_DUPFD) (uncaptured)")] + att3[("unknown", "fcntl(F_DUPFD_CLOEXEC) (uncaptured)")],
       att3[("stale", "openat relative to unknown dirfd")], att3[("stale", "dup2")], att3[("unknown", "creat (uncaptured)")]])
FIG2 = {"workloads": W3P, "E3": [[sum(W3["r1"]["programs"][p]["E3"]["obs"].get(k, 0) for k in ("stale", "unknown")), W3["r1"]["programs"][p]["E3"]["confirmatory"]] for p in W3P],
        "E4": [[sum(W3["r1"]["programs"][p]["E4"]["obs"].get(k, 0) for k in ("stale", "unknown")), W3["r1"]["programs"][p]["E4"]["confirmatory"]] for p in W3P]}
json.dump(FIG2, open(_figdir / "fig2_data.json", "w"), indent=1)

# --- 13. PREREG-W4: all descriptor kinds, stdio type, pipe-aware remedy; rule reachability; corrected census ----
W4D = ROOT / "exp/realwl4"
for _m in ("fdsim3", "score4"):
    sys.modules.pop(_m, None)
sys.path.insert(0, str(W4D))
import importlib
_f4 = importlib.import_module("fdsim3"); _s4 = importlib.import_module("score4")
W4 = {m: _s4.score(str(W4D / "runs" / m), _s4.PROGS) for m in ("file", "pipe")}
def _w4(m, c):
    err = Counter(); n = Counter(); ag = sc = miss = om = 0
    for v in W4[m]["programs"].values():
        x = v[c]; ag += x["agree"]; sc += x["scored"]; miss += x["close_missing"] + x["opens_missing"]
        n.update(x["n"]); err.update(x["errors"])
        om += sum(val for k, val in x["open_confusion"].items() if k.endswith("->malformed"))
    f = sum(v for k, v in err.items() if k.startswith("file|")); fp = sum(v for k, v in err.items() if k.startswith("file|") and k.endswith("program"))
    pi = sum(v for k, v in err.items() if k.startswith("pipe|")); ps = sum(v for k, v in err.items() if k.startswith("pipe|stale"))
    ot = sum(v for k, v in err.items() if k.startswith("other|"))
    return dict(ag=ag, sc=sc, miss=miss, f=f, fp=fp, fn=n["file"], pi=pi, ps=ps, pn=n["pipe"], ot=ot, om=om)
claim("W4: 0 drops in all instances, both conditions; no missing joins", True,
      all(v == 0 for m in W4 for v in W4[m]["drops"].values()) and all(_w4(m, c)["miss"] == 0 for m in W4 for c in _s4.CFGS))
claim("W4: model exact on every scored close (file/pipe conditions, all configs)", True, all(_w4(m, c)["ag"] == _w4(m, c)["sc"] for m in W4 for c in _s4.CFGS))
claim("W4 file-stdio E4: file errors / program-origin / files; pipe errors / stale / pipes; other; malformed opens",
      [103, 33, 6698, 397, 57, 397, 4, 6], [_w4("file", "E4")[k] for k in ("f", "fp", "fn", "pi", "ps", "pn", "ot", "om")])
claim("W4 pipe-stdio E4: file errors / program-origin / files; pipe errors / stale / pipes",
      [40, 33, 6577, 528, 36, 528], [_w4("pipe", "E4")[k] for k in ("f", "fp", "fn", "pi", "ps", "pn")])
claim("W4 E1 errors (both), E8 pipe errors (file, pipe), E8 stale pipes (pipe), E9 file+pipe errors (both), E9 other",
      [0, 0, 397, 528, 88, 0, 0, 4],
      [_w4("file", "E1")["f"] + _w4("file", "E1")["pi"] + _w4("file", "E1")["ot"], _w4("pipe", "E1")["f"] + _w4("pipe", "E1")["pi"] + _w4("pipe", "E1")["ot"],
       _w4("file", "E8")["pi"], _w4("pipe", "E8")["pi"], _w4("pipe", "E8")["ps"],
       _w4("file", "E9")["f"] + _w4("file", "E9")["pi"], _w4("pipe", "E9")["f"] + _w4("pipe", "E9")["pi"], _w4("pipe", "E9")["ot"]])
claim("W4 program-origin file error rate E4 (%), pipe-stdio", 0.5, round(100 * 33 / 6577, 1))
claim("W4 E4 stdio-origin file errors: file / pipe condition", [70, 7], [_w4("file", "E4")["f"] - _w4("file", "E4")["fp"], _w4("pipe", "E4")["f"] - _w4("pipe", "E4")["fp"]])
RA = json.load(open(ROOT / "exp/reach/reach_all.json"))
claim("reachability: shipped rules reading fd-name / identity / capability fields", [5, 3, 2], [len(RA["fd_name"]), len(RA["identity"]), len(RA["capabilities"])])
claim("reachability: fd-name rules evaluate only open/openat/openat2", ["open", "openat", "openat2"], sorted({e for r in RA["fd_name"] for e in r["event_types"]}))
CL2 = json.load(open(ROOT / "exp/census_long/census_long2.json"))
claim("corrected census: pipe and pipe2 uncaptured under repair+default in every release; 0.45.2 candidate events", [True, 62],
      [all({"pipe", "pipe2"} <= set(v["uncaptured"]["rep_def"]) for v in CL2.values()), CL2["0.45.2"]["n_state_writing"]])
_W = _s4.PROGS
FIG2 = {"workloads": _W,
        "program": [sum(v for k, v in W4["file"]["programs"][p]["E4"]["errors"].items() if k.startswith("file|") and k.endswith("program")) for p in _W],
        "stdio": [sum(v for k, v in W4["file"]["programs"][p]["E4"]["errors"].items() if k.startswith("file|") and k.endswith("stdio")) for p in _W],
        "files": [W4["file"]["programs"][p]["E4"]["n"]["file"] for p in _W],
        "pipes": [W4["file"]["programs"][p]["E4"]["n"]["pipe"] for p in _W],
        "pipe_err": [sum(v for k, v in W4["file"]["programs"][p]["E4"]["errors"].items() if k.startswith("pipe|")) for p in _W]}
json.dump(FIG2, open(_figdir / "fig2_data.json", "w"), indent=1)

# --- 14. capture-requirement synthesis: tool output, W5, grid under ES, baselines, COST3 -------------------
SY = ROOT / "exp/synth"; W5D = ROOT / "exp/realwl5"
_syn = json.load(open(SY / "synth_shipped.json"))
claim("synthesis: |S| / equals Falco's ES selection / custom_set size", [67, True, 57],
      [len(_syn["synthesized_capture_set"]), set(_syn["synthesized_capture_set"]) == set(json.load(open(W5D / "capture_ES.json"))), len(_syn["custom_set"])])
claim("synthesis: default capture gaps; repair+rules gap count; handler gaps; instrumentation gaps",
      [["bpf", "setns", "unshare"], 31, ["setpgid"], ["fanotify_init", "perf_event_open", "setfsgid", "setfsuid", "setgroups"]],
      [_syn["configs"]["E1"]["capture_gaps"], len(_syn["configs"]["E4"]["capture_gaps"]), _syn["handler_gaps"], _syn["instrumentation_gaps"]])
claim("synthesis: ES vs E1 dropped calls", ["getsockopt", "mount", "prlimit", "recvfrom", "sendmmsg", "setrlimit", "shutdown", "umount", "umount2"],
      _syn["configs"]["E1"]["captured_but_not_required"])
_sl = json.load(open(SY / "synth_longitudinal.json"))
claim("synthesis across 11 releases: S range; default gaps identical; repair gap range; setpgid always unhandled",
      [[63, 67], True, [19, 31], True],
      [[min(v["S"] for v in _sl.values()), max(v["S"] for v in _sl.values())], all(v["default_gaps"] == ["bpf", "setns", "unshare"] for v in _sl.values()),
       [min(len(v["repair_gaps"]) for v in _sl.values()), max(len(v["repair_gaps"]) for v in _sl.values())], all("setpgid" in v["handler_gaps"] for v in _sl.values())])
for _m in ("fdsim5", "score5"):
    sys.modules.pop(_m, None)
sys.path.insert(0, str(W5D))
_s5 = importlib.import_module("score5")
W5 = _s5.score(str(W5D / "runs/w5"), _s5.PROGS)
def _w5(c):
    err = Counter(); n = Counter(); ag = sc = miss = om = 0
    for v in W5["programs"].values():
        x = v[c]; ag += x["agree"]; sc += x["scored"]; miss += x["close_missing"] + x["opens_missing"]; n.update(x["n"]); err.update(x["errors"])
        om += sum(val for k, val in x["open_confusion"].items() if k.endswith("->malformed"))
    e = lambda kind: sum(v for k, v in err.items() if k.startswith(kind + "|"))
    return [e("file"), e("pipe"), e("socket"), e("other"), om, ag, sc, miss]
claim("W5: drops 0 in all instances; no missing joins", True, all(v == 0 for v in W5["drops"].values()) and all(_w5(c)[7] == 0 for c in _s5.CFGS))
claim("W5 errors file/pipe/socket/other/malformed-open: E1, E4, E9, ES",
      [[6, 0, 0, 0, 0], [60, 528, 3, 6, 6], [20, 0, 3, 6, 0], [6, 0, 0, 0, 0]], [_w5(c)[:5] for c in ("E1", "E4", "E9", "ES")])
claim("W5 denominators files/pipes/sockets/other (E1)", [6645, 528, 47, 6],
      [sum(W5["programs"][p]["E1"]["n"].get(k, 0) for p in _s5.PROGS) for k in ("file", "pipe", "socket", "other")])
claim("W5 model agreement E1, E4, E9, ES", [[7220, 7226], [7226, 7226], [7226, 7226], [7220, 7226]], [_w5(c)[5:7] for c in ("E1", "E4", "E9", "ES")])
_gs = json.load(open(W5D / "grid_runs/gs/ES/score.json"))
claim("GS: per-view identity, class totals, drops, unshare caps", [[8964, 8964], True, 0, [0, 20]],
      [_gs["grid_per_view_agreement"], _gs["all_counts_match"], _gs["drops"], _gs["comparison"]["N1x|post|capE"]["obs"]])
_bc = json.load(open(SY / "baseline_coverage.json"))
_o = _bc["observed_missed_state_only"]
claim("baselines: total state-changing calls; missed by eAudit / repair / E9 / default / synthesized", [14969, 299, 430, 39, 0, 0],
      [sum(_bc["trace_counts_state_only"].values()), _o["eAudit (Table 1)"]["observed_missed"], _o["Falco repair+rules (E4)"]["observed_missed"],
       _o["hand-fixed (E9)"]["observed_missed"], _o["Falco default (E1)"]["observed_missed"], _o["synthesized (ES)"]["observed_missed"]])
claim("baselines: eAudit misses fcntl 281, close_range 11, epoll_create1 6, openat2 1", [281, 11, 6, 1],
      [_o["eAudit (Table 1)"]["by_call"].get(k, 0) for k in ("fcntl", "close_range", "epoll_create1", "openat2")])
_c3 = [l.split("\t") for l in open(ROOT / "exp/cost3/cost3.tsv").read().split("\n") if l]
_m3 = {c: _st.median(int(r[2]) for r in _c3 if r[1] == c) for c in ("E1", "E4", "ES")}
_sy = {c: round(_st.median(float(r[4]) for r in _c3 if r[1] == c), 2) for c in ("none", "E1", "E4", "ES")}
_d = [int([r for r in _c3 if r[0] == str(k) and r[1] == "ES"][0][2]) - int([r for r in _c3 if r[0] == str(k) and r[1] == "E1"][0][2]) for k in range(1, 9)]
claim("COST3: Falco ticks medians E1/E4/ES; sys medians none/E1/E4/ES; ES-E1 median; rounds ES<E1",
      [[22.0, 18.5, 19.0], [0.46, 0.56, 0.53, 0.49], -3.0, 7], [[_m3["E1"], _m3["E4"], _m3["ES"]], [_sy[c] for c in ("none", "E1", "E4", "ES")], _st.median(_d), sum(x < 0 for x in _d)])
# --- 15. answer to AI review 3: W6 against capture-everything, out-of-map census, ruleset sensitivity, Theorem 2 check
W6 = ROOT / "exp/realwl6"
def _w6(run, rule):
    recs = {}
    for c in ("E1", "ES", "ALL"):
        ev = []
        for ln in open(W6 / "runs" / run / c / "falco.out", errors="replace"):
            if f'"rule":"{rule}"' in ln:
                o = json.loads(ln)["output_fields"]; ev.append((o["evt.time"], o["thread.tid"], o["fd.num"], o["fd.name"], o["fd.type"]))
        d = {}; k = Counter()
        for t, tid, fd, nm, ty in sorted(ev): d[(tid, fd, k[(tid, fd)])] = (nm, ty); k[(tid, fd)] += 1
        recs[c] = d
    keys = set(recs["ALL"])
    unm = sum(len(keys ^ set(recs[c])) for c in ("E1", "ES"))
    dif = {c: [k for k in keys if recs[c][k] != recs["ALL"][k]] for c in ("E1", "ES")}
    sock = sum(1 for k in dif["ES"] if (recs["ALL"][k][1] or "") == "ipv4")
    return [len(keys), unm, len(dif["E1"]), len(dif["ES"]), sock]
claim("W6 closes: joined, unmatched, E1!=ALL, ES!=ALL, of which ipv4 (w6a, w6b)", [[7340, 0, 7, 9, 1], [7340, 0, 6, 6, 1]],
      [_w6("w6a", "realwl close probe"), _w6("w6b", "realwl close probe")])
claim("W6 opens: joined, unmatched, E1!=ALL, ES!=ALL (w6a, w6b)", [[8745, 0, 0, 0, 0], [8745, 0, 0, 0, 0]],
      [_w6("w6a", "realwl open probe"), _w6("w6b", "realwl open probe")])
claim("W6 drops in all six instances", True, all("detected: 0" in l for l in (open(W6 / f"runs_{r}.log").read().split("\n") for r in ("w6a", "w6b")) for l in l if "drops" in l))
_cen = Counter(); _ioc = Counter()
for f in sorted((W6 / "runs/census").glob("*.strace")):
    pend = {}
    for ln in open(f, errors="replace"):
        ln = ln.rstrip("\n"); m = re.match(r"^(\d+)\s+(.*) <unfinished \.\.\.>$", ln)
        if m: pend[m.group(1)] = m.group(2); continue
        m = re.match(r"^(\d+)\s+<\.\.\. [a-z0-9_]+ resumed>(.*)$", ln)
        if m and m.group(1) in pend: ln = f"{m.group(1)}  {pend.pop(m.group(1))}{m.group(2)}"
        m = re.match(r"^\d+\s+([a-z0-9_]+)\((.*)", ln)
        if m and re.search(r"\)\s+=\s+\d+", ln):
            _cen[m.group(1)] += 1
            if m.group(1) == "ioctl": _ioc[re.match(r"\d+(?:<[^>]*>)?, (\w+)", m.group(2)).group(1)] += 1
claim("census: successful calls, distinct syscalls, ioctl FIOCLEX, io_uring/getsockopt/pivot_root/fsopen/open_tree calls",
      [73995, 102, 3, 0], [sum(_cen.values()), len(_cen), _ioc["FIOCLEX"],
                           sum(_cen[k] for k in ("io_uring_enter", "io_uring_setup", "getsockopt", "pivot_root", "fsopen", "open_tree"))])
_rs = json.load(open(SY / "ruleset_sensitivity.json"))
_g = lambda k: _rs[k]["S"]
claim("ruleset sensitivity: S shipped / Table-1 set / +incubating / +sandbox / all; identity-only cond-only; network-only cond-only; shipped map v2",
      [66, 67, 76, 74, 78, 57, 51, 69],
      [_g("shipped | conditions+outputs | map v1"), _g("shipped+harness+probes (Table 1) | conditions+outputs | map v1"),
       _g("shipped+incubating | conditions+outputs | map v1"), _g("shipped+sandbox | conditions+outputs | map v1"),
       _g("shipped+incubating+sandbox | conditions+outputs | map v1"), _g("shipped identity-only (2 rules) | conditions | map v1"),
       _g("shipped network-only (1 rules) | conditions | map v1"), _g("shipped | conditions+outputs | map v2")])
_t2 = json.load(open(ROOT / "exp/thm2/thm2_result_B.json"))
_es = lambda h, r, k: _t2["results"][h]["event_sourcing"][r][k] is not None
claim("Thm2 check (close-on-exec model, exact): sufficiency; close/execve never wrong or unknown; fcntl_setfd unknown only; dup3 wrong",
      [True, False, False, [False, True], True],
      [_t2["sufficiency"]["holds"], any(_es("close", r, k) for r in ("OPEN", "CLOSE", "USE") for k in ("wrong", "unknown")),
       any(_es("execve", r, k) for r in ("OPEN", "CLOSE", "USE") for k in ("wrong", "unknown")),
       [_es("fcntl_setfd", "CLOSE", "wrong"), _es("fcntl_setfd", "CLOSE", "unknown")], _es("dup3", "CLOSE", "wrong")])
# --- 16. COST4 (no UDP, ns timing) and W7 (runc container session)
_c4 = [l.split("\t") for l in open(ROOT / "exp/cost4/cost4.tsv").read().split("\n") if l]
_med = lambda c, i, f: _st.median(f(r[i]) for r in _c4 if r[1] == c)
_d4 = lambda a, b: [int([r for r in _c4 if r[0] == str(k) and r[1] == a][0][2]) - int([r for r in _c4 if r[0] == str(k) and r[1] == b][0][2]) for k in range(1, 9)]
claim("COST4: Falco ms medians E1/ES/ALL; sys medians none/E1/ES/ALL; ES<E1 rounds; ALL>E1 and ALL>ES rounds; drops 0 in 24",
      [[524.7, 533.2, 757.2], [1.475, 1.625, 1.65, 1.805], 5, [8, 8], 24],
      [[round(_med(c, 2, int) / 1e6, 1) for c in ("E1", "ES", "ALL")], [round(_med(c, 4, float), 3) for c in ("none", "E1", "ES", "ALL")],
       sum(x < 0 for x in _d4("ES", "E1")), [sum(x > 0 for x in _d4("ALL", "E1")), sum(x > 0 for x in _d4("ALL", "ES"))],
       open(ROOT / "exp/cost4/drops.txt").read().count("detected: 0")])
W6 = ROOT / "exp/realwl7"
claim("W7 closes (joined, unmatched, E1!=ALL, ES!=ALL, ipv4) for w7a, w7b, w7c",
      [[1350, 0, 2, 2, 0], [1345, 0, 2, 0, 0], [1532, 0, 4, 4, 0]], [_w6(r, "realwl close probe") for r in ("w7a", "w7b", "w7c")])
claim("W7 opens agree in every run", [[845, 0, 0, 0, 0], [840, 0, 0, 0, 0], [930, 0, 0, 0, 0]], [_w6(r, "realwl open probe") for r in ("w7a", "w7b", "w7c")])
print("normalization: matches needing live realpath fallback =", _sr.FALLBACK[0], sorted(_sr.FALLBACK_DIRS))
claim("normalization: live-realpath fallback used only for system library links", ["/lib/x86_64-linux-gnu"], sorted(_sr.FALLBACK_DIRS))
fails = [r for r in results if not r[1]]
for cid, ok, e, c in results:
    print(("PASS " if ok else "FAIL ") + cid + (f"  expected={e} computed={c}" if not ok else ""))
print(f"\n{len(results) - len(fails)}/{len(results)} claims reproduced from raw records")
