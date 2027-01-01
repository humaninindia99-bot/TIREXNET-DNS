#!/usr/bin/env bash
# TIREXNET DNS — نصب پنل فقط در دو مرحله: ۱) دامنه NS  ۲) رمز پنل
# بقیه کارها (دانلود، پورت‌ها، فایروال، سرویس، تست سلامت) خودکار است.
set -Eeuo pipefail

APP_ROOT="${TIREXNET_INSTALL_ROOT:-/opt/tirexnet-dns}"
APP_DIR="$APP_ROOT/app"
CONFIG_FILE="$APP_ROOT/config.json"
PASSWORD_FILE="$APP_ROOT/panel.password"
RUN_FILE="$APP_ROOT/run.py"
SERVICE_FILE="${TIREXNET_SERVICE_FILE:-/etc/systemd/system/tirexnet-dns.service}"
PANEL_PORT="${TIREXNET_PANEL_PORT:-2087}"
DNS_PORT="${TIREXNET_DNS_PORT:-53}"
REPO_TARBALL="https://codeload.github.com/humaninindia99-bot/TIREXNET-DNS/tar.gz/refs/heads/main"
TTY="${TIREXNET_TTY:-/dev/tty}"
SKIP_SYSTEMD="${TIREXNET_SKIP_SYSTEMD:-0}"
SOURCE_DIR="${TIREXNET_SOURCE_DIR:-}"
BACKUP_DIR=""; HAD_SERVICE=0; INSTALL_DONE=0; TMP_DIR=""

say() { printf '%s\n' "$*"; }
die() { printf '\nخطا: %s\n' "$*" >&2; exit 1; }

rollback() {
  [ "$INSTALL_DONE" = 1 ] && return 0
  [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
  [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ] || return 0
  say "نصب کامل نشد؛ نسخه قبلی برگردانده می‌شود..."
  if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop tirexnet-dns >/dev/null 2>&1 || true
  fi
  rm -rf "$APP_DIR"
  [ -d "$BACKUP_DIR/app" ] && cp -a "$BACKUP_DIR/app" "$APP_DIR"
  for f in db.sqlite config.json panel.password run.py panel.env; do
    if [ -f "$BACKUP_DIR/$f" ]; then cp -a "$BACKUP_DIR/$f" "$APP_ROOT/$f"; else rm -f "$APP_ROOT/$f"; fi
  done
  [ -f "$BACKUP_DIR/tirexnet-dns.service" ] && cp -a "$BACKUP_DIR/tirexnet-dns.service" "$SERVICE_FILE"
  if [ "$SKIP_SYSTEMD" != 1 ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    [ "$HAD_SERVICE" = 1 ] && systemctl restart tirexnet-dns >/dev/null 2>&1 || true
  fi
}
trap rollback ERR

# ---------- فقط دو سؤال ----------
DOMAIN="${TIREXNET_DOMAIN:-}"; tries=0
while :; do
  tries=$((tries+1)); [ "$tries" -le 5 ] || die "دامنه درست وارد نشد."
  if [ -z "$DOMAIN" ]; then
    [ -r "$TTY" ] || die "این دستور را مستقیم در ترمینال سرور اجرا کن تا دامنه و رمز را بپرسد."
    printf '\nمرحله ۱ از ۲ — دامنه NS تونل را وارد کن (مثلاً t.example.com): ' >"$TTY"
    IFS= read -r DOMAIN <"$TTY" || die "دامنه خوانده نشد."
  fi
  DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed -E 's#^[a-z]+://##; s#/.*$##; s/\.$//; s/^[[:space:]]+//; s/[[:space:]]+$//')"
  printf '%s' "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$' && break
  say "دامنه درست نیست؛ دوباره وارد کن."; DOMAIN=""
done

ADMIN_PW="${TIREXNET_ADMIN_PASSWORD:-}"; tries=0
while [ -z "$ADMIN_PW" ]; do
  tries=$((tries+1)); [ "$tries" -le 5 ] || die "رمز وارد نشد."
  [ -r "$TTY" ] || die "این دستور را مستقیم در ترمینال سرور اجرا کن تا دامنه و رمز را بپرسد."
  printf 'مرحله ۲ از ۲ — رمز ورود پنل را وارد کن: ' >"$TTY"
  IFS= read -r -s ADMIN_PW <"$TTY" || die "رمز خوانده نشد."
  printf '\n' >"$TTY"
  [ -n "$ADMIN_PW" ] || say "رمز خالی نمی‌شود؛ دوباره وارد کن."
done

# ---------- از اینجا به بعد همه‌چیز خودکار ----------
[ "$(id -u)" = 0 ] || die "با sudo اجرا کن: curl -fsSL https://raw.githubusercontent.com/humaninindia99-bot/TIREXNET-DNS/main/install.sh | sudo bash"

need=()
command -v python3 >/dev/null 2>&1 || need+=(python3)
command -v curl >/dev/null 2>&1 || need+=(curl)
command -v tar >/dev/null 2>&1 || need+=(tar)
command -v ss >/dev/null 2>&1 || need+=(iproute2)
if [ "${#need[@]}" -gt 0 ]; then
  say "پیش‌نیازها نصب می‌شوند: ${need[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y >/dev/null && apt-get install -y "${need[@]}" ca-certificates >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 curl tar iproute ca-certificates >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y python3 curl tar iproute ca-certificates >/dev/null
  else
    die "python3 و curl و tar روی سرور نیست و مدیر بسته شناخته‌شده‌ای پیدا نشد."
  fi
fi

detect_public_ip() {
  [ -n "${TIREXNET_PUBLIC_IP:-}" ] && { printf '%s' "$TIREXNET_PUBLIC_IP"; return; }
  local ip=""
  for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(curl -4 -fsS --max-time 6 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    printf '%s' "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' && { printf '%s' "$ip"; return; }
  done
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  [ -n "$ip" ] || ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "$ip"
}
PUBLIC_IP="$(detect_public_ip)"
[ -n "$PUBLIC_IP" ] || die "IP عمومی سرور پیدا نشد."

# موتور DNS روی IP عمومی سرور گوش می‌دهد؛ اگر سرور پشت NAT است روی IP اصلی
# شبکه. این‌طوری stub محلی systemd-resolved روی 127.0.0.53 دست نمی‌خورد.
if ip -4 addr show 2>/dev/null | grep -q "inet $PUBLIC_IP/"; then
  BIND_IP="$PUBLIC_IP"
else
  BIND_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)"
  [ -n "$BIND_IP" ] || BIND_IP="0.0.0.0"
fi
[ -n "${TIREXNET_BIND_IP:-}" ] && BIND_IP="$TIREXNET_BIND_IP"

mkdir -p "$APP_ROOT"; chmod 700 "$APP_ROOT" 2>/dev/null || true
BACKUP_DIR="$APP_ROOT/backup-$(date +%Y%m%d%H%M%S)"; mkdir -p "$BACKUP_DIR"
[ -d "$APP_DIR" ] && cp -a "$APP_DIR" "$BACKUP_DIR/app"
for f in db.sqlite config.json panel.password run.py panel.env; do
  [ -f "$APP_ROOT/$f" ] && cp -a "$APP_ROOT/$f" "$BACKUP_DIR/$f"
done
[ -f "$SERVICE_FILE" ] && cp -a "$SERVICE_FILE" "$BACKUP_DIR/tirexnet-dns.service" && HAD_SERVICE=1

TMP_DIR="$(mktemp -d)"
if [ -n "$SOURCE_DIR" ]; then
  SRC="$SOURCE_DIR"
elif [ -f "./tirexnet_dns/__main__.py" ] && [ -f "./install.sh" ]; then
  SRC="."
else
  say "آخرین نسخه دانلود می‌شود..."
  curl -fsSL "$REPO_TARBALL" -o "$TMP_DIR/app.tar.gz"
  mkdir -p "$TMP_DIR/extract"
  tar xzf "$TMP_DIR/app.tar.gz" -C "$TMP_DIR/extract" --strip-components=1
  SRC="$TMP_DIR/extract"
fi
[ -f "$SRC/tirexnet_dns/panel.py" ] || die "فایل‌های پنل در بسته دانلودشده نیست."

rm -rf "$APP_DIR.new"; mkdir -p "$APP_DIR.new"
cp -a "$SRC/." "$APP_DIR.new/"
find "$APP_DIR.new" -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
rm -rf "$APP_DIR.old"
[ -d "$APP_DIR" ] && mv "$APP_DIR" "$APP_DIR.old"
mv "$APP_DIR.new" "$APP_DIR"; rm -rf "$APP_DIR.old"

umask 077
DOMAIN="$DOMAIN" PANEL_PORT="$PANEL_PORT" DNS_PORT="$DNS_PORT" \
PUBLIC_IP="$PUBLIC_IP" BIND_IP="$BIND_IP" CONFIG_FILE="$CONFIG_FILE" python3 - <<'PY'
import json, os
cfg = {"domain": os.environ["DOMAIN"], "panel_port": int(os.environ["PANEL_PORT"]),
       "dns_port": int(os.environ["DNS_PORT"]), "public_ip": os.environ["PUBLIC_IP"],
       "bind_ip": os.environ["BIND_IP"]}
open(os.environ["CONFIG_FILE"], "w").write(json.dumps(cfg))
PY
printf '%s' "$ADMIN_PW" >"$PASSWORD_FILE"; chmod 600 "$CONFIG_FILE" "$PASSWORD_FILE"
unset ADMIN_PW

cat >"$RUN_FILE" <<'PY'
import base64, json, os, sys, threading
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "app"))
from tirexnet_dns.engine import DB
from tirexnet_dns.server import Server
from tirexnet_dns.client import IR_RESOLVERS, GLOBAL_RESOLVERS
from tirexnet_dns.panel import serve_panel
cfg = json.load(open(os.path.join(ROOT, "config.json")))
password = open(os.path.join(ROOT, "panel.password")).read()
db = DB(os.path.join(ROOT, "db.sqlite"))
db.set("domain", cfg["domain"])
if not db.get("resolvers"):
    db.set("resolvers", json.dumps(IR_RESOLVERS + GLOBAL_RESOLVERS))
priv_b64 = db.get("server_priv")
if priv_b64:
    priv = base64.b64decode(priv_b64)
    from tirexnet_dns.crypto import x25519
    pub = x25519(priv, (9).to_bytes(32, "little"))
    srv = Server(cfg["domain"], db, priv, pub)
else:
    srv = Server(cfg["domain"], db)
    db.set("server_priv", base64.b64encode(srv.priv).decode())
print("TIREXNET DNS", cfg["domain"], "panel", cfg["panel_port"],
      "dns", cfg["bind_ip"], cfg["dns_port"], flush=True)
threading.Thread(target=serve_panel,
                 args=(db, srv.pub, "0.0.0.0", int(cfg["panel_port"]), password, srv),
                 daemon=True).start()
srv.serve(host=cfg["bind_ip"], port=int(cfg["dns_port"]))
threading.Event().wait()
PY
chmod 600 "$RUN_FILE"

# فایروال فقط اگر از قبل روشن است؛ چیزی را خودمان روشن نمی‌کنیم.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  ufw allow "$DNS_PORT"/udp >/dev/null 2>&1 || true
  ufw allow "$DNS_PORT"/tcp >/dev/null 2>&1 || true
  ufw allow "$PANEL_PORT"/tcp >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$DNS_PORT"/udp >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port="$DNS_PORT"/tcp >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port="$PANEL_PORT"/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

if [ "$SKIP_SYSTEMD" != 1 ]; then
  command -v systemctl >/dev/null 2>&1 || die "systemd روی این سرور نیست."
  mkdir -p "$(dirname "$SERVICE_FILE")"
  cat >"$SERVICE_FILE" <<EOF
[Unit]
Description=TIREXNET DNS tunnel + panel
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=/usr/bin/python3 $RUN_FILE
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable tirexnet-dns >/dev/null 2>&1 || true
  systemctl restart tirexnet-dns
  ok=0
  for _ in $(seq 1 30); do
    curl -fsS --max-time 2 "http://127.0.0.1:$PANEL_PORT/healthz" >/dev/null 2>&1 && { ok=1; break; }
    sleep 1
  done
  if [ "$ok" != 1 ]; then
    journalctl -u tirexnet-dns -n 30 --no-pager >&2 || true
    die "پنل بالا نیامد؛ لاگ بالا را ببین. نسخه قبلی برگردانده شد."
  fi
fi

INSTALL_DONE=1; trap - ERR; rm -rf "$TMP_DIR"
cat <<EOF

✅ تمام شد؛ پنل آماده است.

🔗 لینک پنل: http://$PUBLIC_IP:$PANEL_PORT
🔑 رمز ورود: همان رمزی که در مرحله ۲ وارد کردی

فقط این دو رکورد را در DNS دامنه‌ات بزن (Cloudflare: خاکستری / DNS only):
  A    ns.$DOMAIN   →   $PUBLIC_IP
  NS   $DOMAIN      →   ns.$DOMAIN

بعد وارد پنل شو، کاربر بساز و کانفیگ tirexnet:// را کپی کن.
EOF
