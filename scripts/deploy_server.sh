#!/bin/bash
# Deploy TIREXNET DNS v3 (1.3.0) server/panel with backup; restarts ONLY
# tirexnet-dns. SSH/Xray/nginx ports are verified, never touched.
# Usage: SSH_TARGET=root@100.107.152.106 PROXY_CMD="python3 ~/workspace/ssh-proxy.py %h %p" bash scripts/deploy_server.sh
set -euo pipefail
TARGET="${SSH_TARGET:?set SSH_TARGET=root@host}"
SSH=(ssh -o ProxyCommand="${PROXY_CMD:-}" -i "${SSH_KEY:-$HOME/.ssh/id_ed25519}" "$TARGET")
SCP=(scp -o ProxyCommand="${PROXY_CMD:-}" -i "${SSH_KEY:-$HOME/.ssh/id_ed25519}")
if [ -z "${PROXY_CMD:-}" ]; then SSH=(ssh -i "${SSH_KEY:-$HOME/.ssh/id_ed25519}" "$TARGET"); SCP=(scp -i "${SSH_KEY:-$HOME/.ssh/id_ed25519}"); fi
TS=$(date +%Y%m%d%H%M%S)
"${SSH[@]}" "cp -a /opt/tirexnet-dns/app /opt/tirexnet-dns/backup-v3-$TS && cp -a /opt/tirexnet-dns/db.sqlite /opt/tirexnet-dns/db-backup-v3-$TS.sqlite && echo backup-ok $TS"
"${SSH[@]}" 'mkdir -p /tmp/tirexnet-v3-deploy'
"${SCP[@]}" -r tirexnet_dns tests scripts "$TARGET:/tmp/tirexnet-v3-deploy/"
"${SSH[@]}" 'cp -a /tmp/tirexnet-v3-deploy/tirexnet_dns/. /opt/tirexnet-dns/app/tirexnet_dns/ &&
  cp -a /tmp/tirexnet-v3-deploy/tests/. /opt/tirexnet-dns/app/tests/ &&
  cp -a /tmp/tirexnet-v3-deploy/scripts/. /opt/tirexnet-dns/app/scripts/ &&
  find /opt/tirexnet-dns/app/tirexnet_dns -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
  python3 -m py_compile /opt/tirexnet-dns/app/tirexnet_dns/*.py &&
  systemctl restart tirexnet-dns && sleep 4 && systemctl is-active tirexnet-dns &&
  curl -s http://127.0.0.1:2087/healthz; echo; ss -lunpt | grep -E ":(53|2087|22|443|8444)\b"'
echo "deploy done; rollback: cp -a /opt/tirexnet-dns/backup-v3-$TS/. /opt/tirexnet-dns/app/ && systemctl restart tirexnet-dns"
