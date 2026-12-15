#!/usr/bin/env python3
"""Build the runc bundle for W7: rootfs from read-only bind mounts of the host's /usr and /etc (merged-/usr
symlinks), the experiment directory read-only at its host path, a writable /work, tmpfs /tmp."""
import json, os, shutil, sys
B = sys.argv[1]; EXP = '/home/user/research_in/incoming/hist/exp'
R = f'{B}/rootfs'; os.makedirs(R, exist_ok=True)
for d in ['usr', 'etc', 'proc', 'sys', 'dev', 'tmp', 'work', 'home', 'root', 'newroot', EXP.lstrip('/')]: os.makedirs(f'{R}/{d}', exist_ok=True)
for l in ['bin', 'lib', 'lib64', 'sbin']:
    if os.path.islink(f'/{l}') and not os.path.lexists(f'{R}/{l}'): os.symlink(os.readlink(f'/{l}'), f'{R}/{l}')
os.makedirs(f'{B}/work', exist_ok=True); shutil.copy('/usr/bin/bash', f'{B}/work/w7bash')
c = json.load(open(f'{B}/config.json'))
c['root'] = {'path': 'rootfs', 'readonly': False}
c['process'].update({'terminal': False, 'cwd': '/work', 'args': ['/work/w7bash', f'{EXP}/realwl7/w7init.sh'],
                     'env': ['PATH=/usr/bin:/bin', 'HOME=/work', 'LC_ALL=C', 'TERM=dumb']})
caps = sorted(set(c['process']['capabilities']['bounding']) | {'CAP_SYS_ADMIN', 'CAP_SYS_CHROOT', 'CAP_SETUID', 'CAP_SETGID', 'CAP_CHOWN', 'CAP_FOWNER', 'CAP_DAC_OVERRIDE'})
for k in c['process']['capabilities']: c['process']['capabilities'][k] = caps
ro = ['rbind', 'ro']
c['mounts'] += [{'destination': '/usr', 'type': 'bind', 'source': '/usr', 'options': ro},
                {'destination': '/etc', 'type': 'bind', 'source': '/etc', 'options': ro},
                {'destination': EXP, 'type': 'bind', 'source': EXP, 'options': ro},
                {'destination': '/work', 'type': 'bind', 'source': f'{B}/work', 'options': ['rbind', 'rw']}]
c['mounts'] = [m for m in c['mounts'] if m['destination'] != '/tmp'] + [{'destination': '/tmp', 'type': 'tmpfs', 'source': 'tmpfs', 'options': ['nosuid', 'nodev', 'mode=1777']}]
json.dump(c, open(f'{B}/config.json', 'w'), indent=1)
print('bundle ready', caps)
