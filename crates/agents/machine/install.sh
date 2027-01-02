#!/bin/bash
# Docker and gVisor on a sandbox machine (Oracle Linux 9). Run as root, once; running it again changes nothing.
set -euo pipefail
systemctl is-active --quiet agents-box-wall || { echo "the wall is not up: stop" >&2; exit 1; }
if ! command -v docker >/dev/null; then
  dnf -y -q install dnf-plugins-core
  dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
  dnf -y -q install docker-ce docker-ce-cli containerd.io
fi
# Since 2026-12 gVisor ships as one archive; runsc finds its helpers in gvisor-bin beside itself. This release was checked
# on our machine first: take a newer one by changing the sum after running the wall tests on it.
SUM=e3005150a9362e27e645fd2c9786c98bf7e571a6d3d1d2a85ab902a2d4f25bef1cbb80e56cf8b55ef7c874a5995110bfeb8b563add29ace78d6c7320b78969c0
if [ "$(cat /usr/local/lib/gvisor.sum 2>/dev/null)" != "$SUM" ]; then
  d=$(mktemp -d)
  curl -fsSL -o "$d/gvisor.tar.bz2" https://storage.googleapis.com/gvisor/releases/release/latest/x86_64/gvisor.tar.bz2
  echo "$SUM  $d/gvisor.tar.bz2" | sha512sum -c -
  tar -xjf "$d/gvisor.tar.bz2" -C /usr/local/bin --no-same-owner
  rm -rf "$d"
  echo "$SUM" > /usr/local/lib/gvisor.sum
fi
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'J'
{
  "runtimes": { "runsc": { "path": "/usr/local/bin/runsc", "runtimeArgs": ["--signal-unkillable-policy=linux"] } },
  "log-driver": "local",
  "live-restore": true
}
J
systemctl enable docker >/dev/null 2>&1
systemctl restart docker
docker info --format 'docker {{.ServerVersion}}, runtimes {{range $k, $v := .Runtimes}}{{$k}} {{end}}'
/usr/local/bin/runsc --version | head -1
