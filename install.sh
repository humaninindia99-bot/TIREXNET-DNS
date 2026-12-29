#!/usr/bin/env bash
# TIREXNET DNS one-command installer (Ubuntu/Debian)
set -euo pipefail
echo "=== TIREXNET DNS installer v1.1 ==="
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash install.sh"; exit 1; }
DOMAIN="${1:-}"; PANEL_PORT="${2:-2087}"
if [ -z "$DOMAIN" ]; then read -rp "Tunnel domain (e.g. t.yourdomain.com, NS delegated to this server): " DOMAIN; fi
read -rsp "Panel admin password: " ADMIN_PW; echo
apt-get update -y && apt-get install -y python3 git ufw || true
# free port 53 from systemd-resolved stub if present
if ss -lunp | grep -q ':53 '; then
  echo "Port 53 in use; disabling systemd-resolved stub listener..."
  mkdir -p /etc/systemd/resolved.conf.d
  printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/tirexnet.conf
  systemctl restart systemd-resolved || true
fi
install -d /opt/tirexnet-dns
if [ -d /opt/tirexnet-dns/app/.git ]; then git -C /opt/tirexnet-dns/app pull --ff-only || true
elif [ -f ./tirexnet_dns/__main__.py ]; then cp -r . /opt/tirexnet-dns/app
else git clone https://github.com/humaninindia99-bot/TIREXNET-DNS.git /opt/tirexnet-dns/app; fi
cat > /etc/systemd/system/tirexnet-dns.service <<EOF
[Unit]
Description=TIREXNET DNS tunnel + panel
After=network.target
[Service]
WorkingDirectory=/opt/tirexnet-dns/app
Environment=TIREXNET_ADMIN_PASSWORD=$ADMIN_PW
ExecStart=/usr/bin/python3 -m tirexnet_dns server --domain $DOMAIN --db /opt/tirexnet-dns/db.sqlite --port 53 --panel-port $PANEL_PORT
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
EOF
# one-command update helper (panel also has built-in auto-update like 3x-ui)
cat > /usr/local/bin/tirexnet-dns-update <<'UPD'
#!/usr/bin/env bash
set -e
cd /opt/tirexnet-dns/app
cp -f /opt/tirexnet-dns/db.sqlite "/opt/tirexnet-dns/db.sqlite.bak-$(date +%Y%m%d%H%M%S)" 2>/dev/null || true
git pull --ff-only || curl -fsSL https://codeload.github.com/humaninindia99-bot/TIREXNET-DNS/tar.gz/refs/heads/main | tar xz --strip-components=1
systemctl restart tirexnet-dns && echo "TIREXNET DNS updated."
UPD
chmod +x /usr/local/bin/tirexnet-dns-update
ufw allow 53/udp || true; ufw allow 53/tcp || true; ufw allow "$PANEL_PORT"/tcp || true
systemctl daemon-reload; systemctl enable --now tirexnet-dns
sleep 2; systemctl --no-pager status tirexnet-dns | head -20 || true
cat <<EOF

TIREXNET DNS is up.
DNS delegation needed at your registrar/Cloudflare (DNS-only, gray cloud):
  A   ns.$DOMAIN  ->  THIS_SERVER_PUBLIC_IP
  NS  $DOMAIN     ->  ns.$DOMAIN
Panel:  http://THIS_SERVER_IP:$PANEL_PORT   (login, create user, copy tirexnet:// config)
CLI:    cd /opt/tirexnet-dns/app && python3 -m tirexnet_dns user add alice --gb 50 --days 30 --domain $DOMAIN
Logs:   journalctl -u tirexnet-dns -f
Update: tirexnet-dns-update   (or panel -> آپدیت پنل, auto-update toggle inside)
EOF
