#!/usr/bin/env python3
"""PREREG-W5 model = fdsim3 (PREREG-W4 version) plus descriptors received through SCM_RIGHTS: a captured, successful
recvmsg/recvmmsg adds an entry for every descriptor in its SCM_RIGHTS control data (libsinsp reads them from /proc,
process_recvmsg_ancillary_data).

PREREG-W3 model = fdsim_v2 (unchanged rules) plus (1) a prediction for every successful open/openat/openat2:
'malformed' if the directory-relative rule applies, else 'correct'; (2) an optional ABSTAIN variant
(counterfactual parser fix derived from Theorem 1: when the engine knows it lacks the source, it reports
unknown instead of keeping or building a wrong name): dup/dup2/dup3/fcntl(F_DUPFD) with an unknown source
erase the target entry, and a directory-relative open with an unknown dirfd yields an unknown entry.

fdsim_v2 docstring follows.
EXPLORATORY (post hoc, written after the PREREG-W runs) extension of fdsim.py: names of descriptors
opened relative to a directory fd (openat/openat2/open_by_handle_at with dirfd != AT_FDCWD) are built from the
engine's entry for that dirfd; if the engine has no entry for it, or one naming another object, the name is
malformed (libsinsp prints '<UNKNOWN>name'), so the close is predicted 'stale'. Otherwise identical.

Original docstring follows.
PREREG-W model: replay a kernel-truth trace (strace -f -y) through a model of libsinsp 0.26.1's
descriptor table under a capture set, and predict, for every successful close of a filesystem object,
what Falco's fd.name will be: 'correct', 'stale' (an entry naming another object), 'unknown' (no entry),
or 'pre' (entry inherited from before the trace; excluded from confirmatory analysis).

Model (from userspace/libsinsp/parsers.cpp, libs 0.26.1), applied only to captured syscalls:
  open/openat/openat2/creat/open_by_handle_at, pipe*, socket*, accept*, eventfd*, memfd_create, epoll_create*,
  inotify_init*, signalfd*, timerfd_create, userfaultfd, pidfd_open, pidfd_getfd, io_uring_setup, bpf:
      add or overwrite the entry for the returned fd(s)                      (add_fd overwrites)
  dup/dup2/dup3, fcntl(F_DUPFD[_CLOEXEC]): if the source fd has an entry, copy it to the returned fd;
      otherwise do nothing (parse_dup_exit / parse_fcntl_exit return early when the fd info is missing)
  fcntl(F_SETFD): set/clear the entry's close-on-exec flag
  close: remove the entry                     close_range: remove the range, or flag it with CLOEXEC
  clone/fork/vfork/clone3: copy the table (share it with CLONE_FILES)
  execve/execveat (success): purge entries flagged close-on-exec
Kernel truth for each close comes from strace's -y decoration of the closed fd.
Usage as a library: simulate(trace_path, captured_set) -> list of close records."""
import re, sys, json

FD_CREATORS = {"open", "openat", "openat2", "creat", "open_by_handle_at", "socket", "accept", "accept4",
               "eventfd", "eventfd2", "memfd_create", "epoll_create", "epoll_create1", "inotify_init",
               "inotify_init1", "signalfd", "signalfd4", "timerfd_create", "userfaultfd", "pidfd_open",
               "pidfd_getfd", "io_uring_setup", "bpf"}
PAIR_CREATORS = {"pipe", "pipe2", "socketpair"}
CLONES = {"clone", "clone3", "fork", "vfork"}
EXECS = {"execve", "execveat"}
TRACE_SET = sorted(FD_CREATORS | PAIR_CREATORS | CLONES | EXECS |
                   {"dup", "dup2", "dup3", "fcntl", "close", "close_range", "chdir", "fchdir"})

LINE = re.compile(r"^(\d+)\s+(.*)$")
CALL = re.compile(r"^([a-z0-9_]+)\((.*)\)\s+=\s+(-?\d+|\?)(.*)$")
UNF = re.compile(r"^([a-z0-9_]+)\((.*) <unfinished \.\.\.>$")
RES = re.compile(r"^<\.\.\. ([a-z0-9_]+) resumed>(.*)\)\s+=\s+(-?\d+|\?)(.*)$")
DECO = re.compile(r"^(-?\d+)<(.*)>$")


def parse(path):
    """Yield (tid, name, args, ret:int|None, retdeco) in trace order, merging unfinished/resumed."""
    pending = {}
    for raw in open(path, errors="replace"):
        m = LINE.match(raw.rstrip("\n"))
        if not m:
            continue
        tid, rest = int(m.group(1)), m.group(2)
        if rest.startswith("---") or rest.startswith("+++"):
            continue
        u = UNF.match(rest)
        if u:
            pending[tid] = (u.group(1), u.group(2))
            if u.group(1) in CLONES:      # the child may run before the parent's return is printed
                yield tid, "@clone_start", u.group(2), None, None
            continue
        r = RES.match(rest)
        if r:
            if tid not in pending:
                continue
            name, args = pending.pop(tid)
            args = args + r.group(2)
            ret, tail = r.group(3), r.group(4)
        else:
            c = CALL.match(rest)
            if not c:
                continue
            name, args, ret, tail = c.group(1), c.group(2), c.group(3), c.group(4)
        reti = None if ret == "?" else int(ret)
        deco = None
        t = tail.strip()
        if t.startswith("<") and t.endswith(">"):
            deco = t[1:-1]
        yield tid, name, args, reti, deco


def split_args(s):
    """Split a strace argument string at top-level commas."""
    out, depth, cur, q = [], 0, "", False
    i = 0
    while i < len(s):
        ch = s[i]
        if q:
            cur += ch
            if ch == "\\" and i + 1 < len(s):
                cur += s[i + 1]; i += 1
            elif ch == '"':
                q = False
        elif ch == '"':
            q = True; cur += ch
        elif ch in "([{<":
            depth += 1; cur += ch
        elif ch in ")]}>":
            depth -= 1; cur += ch
        elif ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def fdnum(arg):
    m = re.match(r"^(-?\d+)", arg.strip())
    return int(m.group(1)) if m else None


def fddeco(arg):
    m = DECO.match(arg.strip())
    return m.group(2) if m else None


class Table:
    __slots__ = ("e", "closed", "ranges", "pre")

    def __init__(self, pre=False):
        self.e, self.closed, self.ranges, self.pre = {}, set(), [], pre

    def copy(self):
        t = Table(self.pre)
        t.e = dict(self.e); t.closed = set(self.closed); t.ranges = list(self.ranges)
        return t

    def get(self, fd):
        if fd in self.e:
            return self.e[fd]
        if self.pre and fd not in self.closed and not any(a <= fd <= b for a, b in self.ranges):
            return ("PRE", False)          # inherited from before the trace: engine has *some* entry
        return None

    def put(self, fd, obj, cloexec):
        self.e[fd] = (obj, cloexec)

    def remove(self, fd):
        self.e.pop(fd, None); self.closed.add(fd)


def simulate(trace, captured, abstain=False, opens=None):
    tables, owner, closes = {}, {}, []
    root = None
    pending_clone = {}     # parent tid -> clone args, while the clone call is unfinished in the trace
    root_execs = [0]
    bookkeeping = set()    # processes the launcher forks before exec'ing the workload (W4 pipe drain)

    def tab(tid):
        nonlocal root
        if tid not in owner:
            if root is None:
                root = tid
                tables[tid] = Table(pre=True); owner[tid] = tid
            elif pending_clone:   # child seen before its parent's clone returns: libsinsp creates it
                ptid = list(pending_clone)[-1]           # from the child's own clone exit event
                pargs = pending_clone[ptid]
                if (ptid == root and root_execs[0] < 2) or ptid in bookkeeping:
                    bookkeeping.add(tid)
                if "CLONE_FILES" in pargs:
                    owner[tid] = owner[ptid]
                else:
                    tables[tid] = tables[owner[ptid]].copy(); owner[tid] = tid
            else:
                tables[tid] = Table(pre=False); owner[tid] = tid
        return tables[owner[tid]]

    for tid, name, args, ret, deco in parse(trace):
        if name == "@clone_start":
            tab(tid); pending_clone[tid] = args
            continue
        t = tab(tid)
        a = split_args(args)
        cap = name in captured
        if name == "close":
            fd = fdnum(a[0]) if a else None
            if ret is not None and ret == 0 and fd is not None:
                truth = fddeco(a[0])
                ent = t.get(fd)
                if ent is None:
                    pred = "unknown"; obj = None
                elif ent[0] == "PRE" or (isinstance(ent[0], str) and ent[0].startswith("PRE:")):
                    pred = "pre"; obj = ent[0]
                else:
                    obj = ent[0]; pred = "correct" if obj == truth else "stale"
                if tid in bookkeeping:
                    pred = "pre"
                closes.append({"tid": tid, "fd": fd, "truth": truth, "pred": pred, "engine_obj": obj})
                if cap:
                    t.remove(fd)
            continue
        if name in CLONES:
            pending_clone.pop(tid, None)
        if not cap or ret is None or ret < 0:
            continue
        if name in FD_CREATORS:
            bad = False
            if name in ("openat", "openat2", "open_by_handle_at") and a and not a[0].startswith("AT_FDCWD"):
                dent = t.get(fdnum(a[0]))
                ddeco = fddeco(a[0])
                if dent is None or (dent[0] != "PRE" and not str(dent[0]).startswith("PRE:") and dent[0] != ddeco):
                    bad = True
                    deco = "MALFORMED:" + str(deco)
            if opens is not None and name in ("open", "openat", "openat2"):
                opens.append({"tid": tid, "fd": ret, "truth": (deco or "").replace("MALFORMED:", ""),
                              "pred": "malformed" if bad else "correct", "pre_root": t.pre})
            if abstain and bad:
                t.e.pop(ret, None); t.closed.add(ret); continue
            cloexec = "O_CLOEXEC" in args or "SOCK_CLOEXEC" in args or "EFD_CLOEXEC" in args or \
                      "MFD_CLOEXEC" in args or "EPOLL_CLOEXEC" in args or "IN_CLOEXEC" in args or \
                      "SFD_CLOEXEC" in args or "TFD_CLOEXEC" in args
            t.put(ret, deco, cloexec)
        elif name in PAIR_CREATORS:
            # fixed before PREREG-W4: decorations contain ']' (e.g. pipe:[123]); match whole decorated fds
            fds = re.findall(r"(\d+)<((?:pipe|socket|UNIX-STREAM|UNIX-DGRAM|UNIX-SEQPACKET|anon_inode):\[?[^>]*?\]?)>", args)
            cloexec = "O_CLOEXEC" in args or "SOCK_CLOEXEC" in args
            for f, o in fds[:2]:
                t.put(int(f), o, cloexec)
        elif name in ("recvmsg", "recvmmsg"):
            if "SCM_RIGHTS" in args:
                for m in re.finditer(r"cmsg_data=\[([^\]]*(?:\][^\]]*)*?)\]\}", args):
                    for f, o in re.findall(r"(\d+)<([^>]*)>", m.group(1)):
                        t.put(int(f), o, "MSG_CMSG_CLOEXEC" in args)
        elif name in ("dup", "dup2", "dup3"):
            src = t.get(fdnum(a[0]))
            if abstain and src is None:
                t.e.pop(ret, None); t.closed.add(ret); continue
            if src is not None and not (name != "dup" and fdnum(a[0]) == ret):
                cl = name == "dup3" and "O_CLOEXEC" in args
                obj = src[0] if src[0] != "PRE" else "PRE:%d" % fdnum(a[0])
                t.put(ret, obj, cl)
        elif name == "fcntl":
            cmd = a[1] if len(a) > 1 else ""
            src = t.get(fdnum(a[0]))
            if cmd in ("F_DUPFD", "F_DUPFD_CLOEXEC"):
                if abstain and src is None:
                    t.e.pop(ret, None); t.closed.add(ret)
                elif src is not None:
                    obj = src[0] if src[0] != "PRE" else "PRE:%d" % fdnum(a[0])
                    t.put(ret, obj, cmd == "F_DUPFD_CLOEXEC")
            elif cmd == "F_SETFD" and src is not None and src[0] != "PRE":
                t.put(fdnum(a[0]), src[0], "FD_CLOEXEC" in (a[2] if len(a) > 2 else ""))
        elif name == "close_range":
            lo, hi = fdnum(a[0]), a[1].strip()
            hi = (2 ** 32 - 1) if not hi.lstrip("-").isdigit() else int(hi)
            if "CLOSE_RANGE_CLOEXEC" in args:
                for f in list(t.e):
                    if lo <= f <= hi:
                        t.e[f] = (t.e[f][0], True)
            else:
                for f in list(t.e):
                    if lo <= f <= hi:
                        t.e.pop(f)
                t.ranges.append((lo, hi))
        elif name in CLONES:
            child = ret
            pending_clone.pop(tid, None)
            if (tid == root and root_execs[0] < 2) or tid in bookkeeping:
                bookkeeping.add(child)
            if child not in owner:
                if "CLONE_FILES" in args:
                    owner[child] = owner[tid]
                else:
                    tables[child] = t.copy(); owner[child] = child
        elif name in EXECS:
            for f in [f for f, (o, c) in t.e.items() if c]:
                t.e.pop(f)
            if tid == root:
                root_execs[0] += 1
                if root_execs[0] == 2:     # the launcher has closed every inherited fd and exec'd the
                    t.pre = False          # workload: no engine entry predates the trace any more
    return closes


def is_fs(truth):
    return truth is not None and truth.startswith("/") and not truth.startswith("/memfd:")


def summarize(closes):
    from collections import Counter
    c = Counter(r["pred"] for r in closes if is_fs(r["truth"]))
    return dict(c)


if __name__ == "__main__":
    trace, capfile = sys.argv[1], sys.argv[2]
    captured = set(json.load(open(capfile)))
    print(json.dumps(summarize(simulate(trace, captured))))
