#!/usr/bin/env python3
"""Capture-requirement synthesis for rule-driven monitors that rebuild state from selected events.

Inputs
  (1) a ruleset (Falco YAML): the events each rule selects and the fields it reads (conditions and outputs);
  (2) a monitor-independent KERNEL REQUIREMENT MAP: for each family of reported fields, the system calls that
      can change the kernel state that the family mirrors (Linux semantics; man pages cited inline);
  (3) the monitor's handler set: which events its parser handles (libsinsp dispatch table).
Output
  S = events named by the rules  U  { s in KW(F) : the monitor handles s }   where F = field families the rules read,
  plus two gap lists:
    capture gaps(config C) = KW(F) n handled  \\  C      (the configuration starves a handled writer)
    handler gaps           = KW(F)  \\  handled           (no configuration can keep the field correct)
Soundness (Theorem in the paper): if every kernel writer of the state mirrored by F is captured and handled
correctly, then at every captured event the engine's value of each field in F equals the value it would have
under full capture; capture alone is therefore never the cause of an error in F.
Usage: python3 -I capsynth.py <rules.yaml> [more rules...] --parsers <libsinsp parsers.cpp> --event-table <event_table.c>
       [--config <name>=<selected-set.json> ...]"""
import argparse, json, re, sys
import yaml

# --- (2) kernel requirement map (monitor-independent) -------------------------------------------------------
FD = ["open", "openat", "openat2", "creat", "open_by_handle_at",              # open(2), openat2(2), open_by_handle_at(2)
      "dup", "dup2", "dup3", "fcntl",                                           # dup(2); fcntl(2) F_DUPFD[_CLOEXEC]
      "close", "close_range",                                                   # close(2), close_range(2)
      "pipe", "pipe2", "socket", "socketpair", "accept", "accept4",             # pipe(2), socket(2), socketpair(2), accept(2)
      "eventfd", "eventfd2", "epoll_create", "epoll_create1", "inotify_init", "inotify_init1",
      "signalfd", "signalfd4", "timerfd_create", "memfd_create", "userfaultfd",
      "pidfd_open", "pidfd_getfd", "io_uring_setup", "bpf", "perf_event_open", "fanotify_init",
      "recvmsg", "recvmmsg",                                                    # unix(7): SCM_RIGHTS installs descriptors
      "connect", "bind",                                                        # socket addresses reported for socket fds
      "execve", "execveat",                                                     # close-on-exec descriptors are closed
      "clone", "clone3", "fork", "vfork", "unshare"]                            # descriptor table copied/shared/unshared
CWD = ["chdir", "fchdir", "chroot", "clone", "clone3", "fork", "vfork", "unshare"]   # path_resolution(7): relative names
CRED = ["setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setfsuid", "setfsgid", "setgroups",
        "capset", "prctl", "execve", "execveat", "unshare", "setns", "clone", "clone3", "fork", "vfork"]  # credentials(7)
CAPS = ["capset", "prctl", "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setfsuid", "setfsgid",
        "execve", "execveat", "unshare", "setns", "clone", "clone3", "fork", "vfork"]      # capabilities(7), user_namespaces(7)
PROC = ["clone", "clone3", "fork", "vfork", "execve", "execveat", "prctl", "setsid", "setpgid", "procexit"]  # comm/exe/args/session/pgid; exit removes the entry
KW = {"fd": FD, "cwd": CWD, "cred": CRED, "caps": CAPS, "proc": PROC}

# Field prefixes -> kernel-state families they report. fd.* names depend on the descriptor table and on the cwd
# used to resolve relative paths; proc.* includes proc.cwd.
FIELD_FAMILIES = [
    (re.compile(r"\bfd\.\w+"), {"fd", "cwd"}),
    (re.compile(r"\b(user|group)\.\w+"), {"cred"}),
    (re.compile(r"\bthread\.cap_\w+"), {"caps", "cred"}),
    (re.compile(r"\b(proc|thread)\.(?!cap_)\w+"), {"proc", "cwd"}),
]


def rules_info(paths, conditions_only=False):
    items = []
    for p in paths:
        items += yaml.safe_load(open(p)) or []
    macros = {i["macro"]: i["condition"] for i in items if "macro" in i}
    lists = {i["list"]: i["items"] for i in items if "list" in i}

    memo = {}
    def expand_macro(name, stack=()):
        if name in memo: return memo[name]
        if name in stack: return name            # cyclic reference: leave unexpanded
        memo[name] = "(" + expand(macros[name], stack + (name,)) + ")"
        return memo[name]
    def expand(c, stack=()):
        return re.sub(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b",
                      lambda m: expand_macro(m.group(0), stack) if m.group(0) in macros else m.group(0), c)
    events, fams = set(), set()
    for i in items:
        if "rule" not in i or i.get("enabled", True) is False:
            continue
        text = expand(i.get("condition", "")) + ("" if conditions_only else " " + str(i.get("output", "")))
        for pat, f in FIELD_FAMILIES:
            if pat.search(text):
                fams |= f
        c = expand(i.get("condition", ""))
        for m in re.finditer(r"evt\.type\s*=\s*([a-z_0-9]+)", c):
            events.add(m.group(1))
        for m in re.finditer(r"evt\.type\s+in\s*\(([^)]*)\)", c):
            for t in m.group(1).split(","):
                t = t.strip()
                events.update(lists.get(t, [t]) if t else [])
    events = {e for e in events if re.fullmatch(r"[a-z_][a-z0-9_]*", e)}   # drop tokens of nested expansions
    return events, fams


# Writers found by the kernel call-graph audit (exp/kmap, Linux 6.18) that map v1 omits.
MAP_V2_EXTRA = {"fd": ["ioctl", "getsockopt", "read", "readv", "pread64", "io_uring_enter", "fsopen", "fsmount", "fspick",
                       "open_tree", "open_tree_attr", "mq_open", "memfd_secret", "landlock_create_ruleset", "fcntl64"],
                "cwd": ["pivot_root", "setns"]}


def handled_syscalls(parsers, event_table):
    """Syscalls whose exit event the libsinsp parser dispatch handles (any handler other than store_event)."""
    src = open(parsers).read(); lines = src.splitlines()
    start = next(i for i, l in enumerate(lines) if "void sinsp_parser::process_event(" in l)
    end = next(i for i in range(start, len(lines)) if lines[i].strip().startswith("default:"))
    handled, pending = set(), []
    for l in lines[start:end]:
        for m in re.finditer(r"case (PPME_\w+):", l):
            pending.append(m.group(1))
        m = re.search(r"\b(parse_\w+)\(", l)
        if m and pending:
            handled.update(pending)
        if re.search(r"\bbreak;", l):
            pending = []
    et = open(event_table).read(); name = {}
    for m in re.finditer(r"\[(PPME_\w+)\]\s*=\s*\{\s*\"(\w+)\"", et):
        name[m.group(1)] = m.group(2)
    # exit events of syscalls, plus the process-exit event (an enter-only event)
    return {name[e] for e in handled if e in name and (e.endswith("_X") or e.startswith("PPME_PROCEXIT"))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("rules", nargs="+"); ap.add_argument("--parsers", required=True); ap.add_argument("--event-table", required=True)
    ap.add_argument("--config", action="append", default=[])
    ap.add_argument("--conditions-only", action="store_true", help="families from rule conditions only (not outputs)")
    ap.add_argument("--map", default="v1", choices=["v1", "v2"], help="v2 adds the writers found by the kernel audit")
    a = ap.parse_args()
    events, fams = rules_info(a.rules, a.conditions_only)
    kw = {f: list(v) + (MAP_V2_EXTRA.get(f, []) if a.map == "v2" else []) for f, v in KW.items()}
    need = sorted({s for f in fams for s in kw[f]})
    handled = handled_syscalls(a.parsers, a.event_table)
    S = sorted(events | (set(need) & handled))
    et = open(a.event_table).read(); with_events = set(re.findall(r'\]\s*=\s*\{\s*"(\w+)"', et))
    out = {"field_families_read": sorted(fams), "rule_events": sorted(events), "kernel_writers_required": need,
           "handler_gaps": sorted((set(need) - handled) & with_events), "instrumentation_gaps": sorted(set(need) - with_events), "synthesized_capture_set": S,
           "custom_set": sorted(set(need) & handled)}
    for c in a.config:
        n, p = c.split("=", 1); sel = set(json.load(open(p)))
        out.setdefault("configs", {})[n] = {"capture_gaps": sorted((set(need) & handled) - sel),
                                            "captured_but_not_required": sorted(sel - set(S))}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
