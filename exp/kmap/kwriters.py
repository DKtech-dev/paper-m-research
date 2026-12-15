#!/usr/bin/env python3
"""Derive, from Linux kernel source, which system calls can reach the kernel's state choke points:
descriptor install / remove / close-on-exec, cwd/root, credentials.

Method (lexical, auditable; a candidate generator, not a proof):
 1. Parse C function definitions (kernel style: '{' alone at column 0, body to the next line starting '}');
    SYSCALL_DEFINEn(name, ...) becomes node sys_<name>.  Nodes are name@file; a call resolves to a
    definition in the same file if there is one, else to every definition of that name.
 2. Indirect calls through operation tables: '.field = fn,' adds fn under pseudo-node OPS.field; syscalls
    that dispatch through such tables (ioctl, read, recvmsg, getsockopt, io_uring_enter) get edges to them.
 3. Reverse breadth-first search from the sinks, propagating only through functions defined in the
    subsystems that own this state (ALLOW) and never through infrastructure (STOP); depth <= MAXD.
Process exit (exit_files via do_exit) is listed separately rather than propagated, since every fatal
path reaches it.
Usage: python3 -I kwriters.py <linux-src> [out.json]"""
import os, re, sys, json
from collections import defaultdict, deque
SRC = sys.argv[1]; OUT = sys.argv[2] if len(sys.argv) > 2 else 'kwriters.json'
MAXD = 8
KW = set('if for while switch return sizeof typeof __typeof__ defined likely unlikely do else case goto break continue'.split())
SINKS = {
 'fd_install': ['fd_install', 'receive_fd', 'receive_fd_replace', 'replace_fd', 'do_dup2'],
 'fd_remove': ['close_fd', 'file_close_fd', 'file_close_fd_locked', 'do_close_on_exec', '__range_close'],
 'fd_cloexec': ['set_close_on_exec', '__set_close_on_exec'],
 'cwd_root': ['set_fs_pwd', 'set_fs_root', 'chroot_fs_refs'],
 'cred': ['commit_creds'],
}
ALLOW = ('fs/', 'kernel/fork.c', 'kernel/cred.c', 'kernel/sys.c', 'kernel/nsproxy.c', 'kernel/user_namespace.c',
         'kernel/capability.c', 'kernel/pid.c', 'kernel/seccomp.c', 'kernel/bpf/', 'kernel/events/core.c', 'kernel/groups.c',
         'kernel/uid16.c', 'kernel/exit.c', 'kernel/signal.c', 'net/socket.c', 'net/core/scm.c', 'net/core/sock.c',
         'net/unix/', 'io_uring/', 'ipc/mqueue.c', 'security/landlock/', 'mm/memfd.c', 'mm/secretmem.c',
         'mm/userfaultfd.c', 'drivers/dma-buf/', 'virt/kvm/', 'include/linux/', 'security/commoncap.c', 'security/keys/',
         'security/security.c', 'kernel/ptrace.c')
STOP = {'do_exit', 'do_group_exit', 'make_task_dead', 'kthread', 'kthread_exit', 'user_mode_thread', 'kernel_thread',
        'call_usermodehelper_exec_async', 'ERR_PTR', 'IS_ERR', 'PTR_ERR', 'kfree', 'printk', 'signal'}
INDIRECT_ENTRY = {
 'sys_ioctl': ['unlocked_ioctl', 'compat_ioctl'], 'sys_read': ['read', 'read_iter'], 'sys_readv': ['read_iter'],
 'sys_pread64': ['read', 'read_iter'], 'sys_io_uring_enter': ['issue'], 'sys_getsockopt': ['getsockopt'],
 'sys_setsockopt': ['setsockopt'], 'sys_recvmsg': ['recvmsg'], 'sys_recvmmsg': ['recvmsg'],
}
hdr_re = re.compile(r'(COMPAT_)?SYSCALL_DEFINE\d\((\w+)')
sig_end = re.compile(r'\)\s*(?:__\w+(?:\([^)]*\))?\s*)*$')
defs = defaultdict(set)          # name -> {files}
rawcalls = {}                    # node -> set(callee names)
indirect = defaultdict(set)      # field -> {callee names}
for root, _, files in os.walk(SRC):
    for fn in files:
        if not fn.endswith(('.c', '.h')): continue
        path = os.path.join(root, fn); rel = os.path.relpath(path, SRC)
        lines = open(path, errors='replace').read().split('\n')
        txt = '\n'.join(lines)
        for m in re.finditer(r'\.(\w+)\s*=\s*(\w+)\s*,', txt): indirect[m.group(1)].add(m.group(2))
        for m in re.finditer(r'LSM_HOOK_INIT\((\w+),\s*(\w+)\)', txt): indirect['lsm_' + m.group(1)].add(m.group(2))
        i = 0
        while i < len(lines):
            if lines[i].rstrip() == '{':
                j = i - 1; sig = []
                while (j >= 0 and lines[j].strip() and not lines[j].rstrip().endswith((';', '}', '*/')) and not lines[j].startswith('#')
                       and not lines[j].lstrip().startswith(('*', '/*', '//')) and len(sig) < 8):
                    sig.insert(0, lines[j]); j -= 1
                s = ' '.join(sig).strip(); name = None
                if sig_end.search(s):
                    m = hdr_re.search(s)
                    if m: name = ('compat_sys_' if m.group(1) else 'sys_') + m.group(2)
                    else:
                        m = re.search(r'(\w+)\s*\(', s)
                        if m and m.group(1) not in KW: name = m.group(1)
                k = i + 1
                while k < len(lines) and not lines[k].startswith('}'): k += 1
                if name:
                    defs[name].add(rel)
                    body = '\n'.join(lines[i:k])
                    body = re.sub(r'/\*.*?\*/', ' ', body, flags=re.S); body = re.sub(r'//[^\n]*', ' ', body)
                    body = re.sub(r"'(?:\\.|[^'\\])'", "''", body)
                    body = re.sub(r'"(?:\\.|[^"\\\n])*"', '""', body)
                    rawcalls[f'{name}@{rel}'] = {c for c in re.findall(r'\b([A-Za-z_]\w*)\s*\(', body) if c not in KW}
                i = k
            i += 1
def resolve(callee, file):
    if callee not in defs: return [callee] if callee.startswith('OPS.') else []
    return [f'{callee}@{file}'] if file in defs[callee] else [f'{callee}@{f}' for f in defs[callee]]
rev = defaultdict(set)
for node, cs in rawcalls.items():
    name, file = node.split('@', 1)
    if name in INDIRECT_ENTRY: cs = cs | {'OPS.' + f for f in INDIRECT_ENTRY[name]}
    for c in cs:
        for t in resolve(c, file): rev[t].add(node)
for field, fns in indirect.items():
    for f in fns:
        for fl in defs.get(f, ()): rev[f'{f}@{fl}'].add('OPS.' + field)
for name in list(defs):            # security_<hook>() dispatches to every LSM's <hook> implementation
    if name.startswith('security_') and 'lsm_' + name[9:] in indirect:
        for fl in defs[name]: rev['OPS.lsm_' + name[9:]].add(f'{name}@{fl}')
for sc, fields in INDIRECT_ENTRY.items():
    for fl in defs.get(sc, ()):
        for f in fields: rev['OPS.' + f].add(f'{sc}@{fl}')
def allowed(node):
    if node.startswith('OPS.'): return True
    name, file = node.split('@', 1)
    return name not in STOP and file.startswith(ALLOW)
res = {}
for fam, sinks in SINKS.items():
    dist = {}; nxt = {}; q = deque()
    for s in sinks:
        for fl in defs.get(s, ()): dist[f'{s}@{fl}'] = 0; q.append(f'{s}@{fl}')
    while q:
        x = q.popleft()
        if dist[x] >= MAXD: continue
        for p in rev.get(x, ()):
            if p not in dist and allowed(p): dist[p] = dist[x] + 1; nxt[p] = x; q.append(p)
    sysc = {}
    for f in dist:
        n = f.split('@')[0]
        if n.startswith(('sys_', 'compat_sys_')):
            path = [f]; y = f
            while y in nxt: y = nxt[y]; path.append(y)
            key = n[4:] if n.startswith('sys_') else n
            if key not in sysc or sysc[key]['depth'] > dist[f]:
                sysc[key] = {'depth': dist[f], 'path': [p.split('@')[0] for p in path], 'via_ops': [p for p in path if p.startswith('OPS.')]}
    res[fam] = dict(sorted(sysc.items()))
    print(f'{fam:11s} {len(sysc):3d} syscalls (incl. compat); {sum(bool(v["via_ops"]) for v in sysc.values())} via operation tables')
json.dump({'method': __doc__, 'sinks': SINKS, 'allow': ALLOW, 'stop': sorted(STOP), 'maxdepth': MAXD,
           'indirect_entry': INDIRECT_ENTRY, 'by_family': res}, open(OUT, 'w'), indent=1)
