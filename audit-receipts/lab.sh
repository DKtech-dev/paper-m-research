#!/bin/bash
# Run in receipts/. Uses loopback only and ephemeral copy-on-write disks.
set -euo pipefail
umask 077
vmroot=${1:?lab VM directory}
dest=${2:?new output directory}
mkdir -p "$dest"
for id in vm-a; do
 (
  src="$vmroot/$id"
  scratch=$(mktemp -d)
  port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none -monitor none -no-reboot \
    -drive "file=$src/disk.qcow2,if=virtio,format=qcow2,snapshot=on" \
    -drive "file=$src/seed.iso,if=virtio,format=raw,snapshot=on" \
    -netdev "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0 \
    -serial "file:$scratch/boot" >"$scratch/log" 2>&1 &
  pid=$!
  endvm() { kill "$pid" 2>/dev/null || true; wait "$pid" || true; }
  trap endvm EXIT
  guest() { ssh -i "$src/id_vm" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$scratch/known" -p "$port" lab@127.0.0.1 "$@"; }
  for attempt in {1..40};do
   if ! kill -0 "$pid" 2>/dev/null;then tail -2 "$scratch/log";exit 1;fi
   if guest true 2>/dev/null;then break;fi
   sleep 1
  done
  binfile=$3
  sum=dff957fc7b30ba9dbd778cb2703338c8fdf002b31b07d5b4b5fdc5b79f99d449
  echo "$sum  $binfile"|sha256sum -c -
  guest 'umask 077;cat > ~/collector-test && chmod 700 ~/collector-test' <"$binfile"
  guest "umask 077;cat > ~/projection.json" <data.json
  test ! -e "$dest/observations.json"
  guest "python3 -IB - ./collector-test $sum" <collector.py > "$dest/observations.json"
 )
done
