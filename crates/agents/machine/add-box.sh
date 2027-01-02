#!/bin/bash
# Adds or updates one environment's box on a sandbox machine. Run as root, after install.sh, from a folder holding agents-box,
# agents-box.toml, agents-box@.service, agents-box.nft and the image's files in image/.
#   add-box.sh <dev|stage|prod> <port> <address that may call it>
set -euo pipefail
name=$1 port=$2 caller=$3
cd "$(dirname "$0")"
id agents-box >/dev/null 2>&1 || useradd --system --no-create-home --shell /sbin/nologin agents-box
usermod -aG docker agents-box
install -m 0755 -o root agents-box /usr/local/bin/agents-box.new && mv /usr/local/bin/agents-box.new /usr/local/bin/agents-box
command -v restorecon >/dev/null && restorecon /usr/local/bin/agents-box
install -d -m 0755 /etc/agents-box
install -m 0644 agents-box.toml /etc/agents-box/agents-box.toml
install -m 0644 agents-box@.service /etc/systemd/system/agents-box@.service
install -m 0644 agents-box.nft /etc/nftables/agents-box.nft
nft -f /etc/nftables/agents-box.nft  # at once, as one change; restarting the wall would restart the boxes too
# Made here once, and never shown. Copy it from this file into that environment's agents-exec settings ([box] token).
if [ ! -e "/etc/agents-box/$name.env" ]; then
  (umask 077; printf 'MODLIX__BOX__TOKEN=%s\nMODLIX__SERVER__PORT=%s\n' "$(openssl rand -hex 32)" "$port" > "/etc/agents-box/$name.env")
fi
rule="rule family=\"ipv4\" source address=\"$caller/32\" port port=\"$port\" protocol=\"tcp\" accept"
firewall-cmd --quiet --query-rich-rule="$rule" || { firewall-cmd --quiet --add-rich-rule="$rule"; firewall-cmd --quiet --permanent --add-rich-rule="$rule"; }
# On the machine's own network: the wall lets no container out, this build's neither.
docker build --quiet --network host --tag modlix-agent-python:current image
systemctl daemon-reload
systemctl enable --quiet "agents-box@$name"
systemctl restart "agents-box@$name"
for _ in $(seq 30); do curl -fsS -m 2 "localhost:$port/readyz" >/dev/null 2>&1 && { echo "$name answers on $port"; exit 0; }; sleep 1; done
journalctl -u "agents-box@$name" -n 20 --no-pager; exit 1
