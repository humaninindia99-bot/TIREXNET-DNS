import base64, hashlib, hmac, html, json, os, secrets, socket, struct
import threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from .engine import make_uri, normalize_cfg, DEFAULT_DOH, DEFAULT_DOT, QTYPES
from .client import IR_RESOLVERS, GLOBAL_RESOLVERS, Client, scan_resolvers
from . import updater

# TIREXNET DNS panel v3 (1.3.1) — same mini-app style (sage/burgundy/orange
# neo-brutalist cards), stronger management: live engine status, full engine
# settings with button-style query-type selection, per-user config settings,
# delegation/resolver/connection tests, logs, backup/restore, in-panel
# update, random session tokens + CSRF + login rate limiting.
CSS = """
*{box-sizing:border-box}html{color-scheme:light}
body{margin:0;background:#c8d0c2;color:#1d2420;font:15px/1.7 system-ui,'Segoe UI',Tahoma,sans-serif}
a{color:#8e1f47}button,input,textarea,select{font:inherit}
:focus-visible{outline:3px solid #f59e2e;outline-offset:2px}
.wrap{max-width:1080px;margin:0 auto;padding:18px 16px 110px}
.top{position:sticky;top:0;z-index:5;background:#c8d0c2;border-bottom:2px solid #1d2420}
.top-in{max-width:1080px;margin:0 auto;padding:12px 16px;display:flex;align-items:center;gap:12px}
.logo{width:46px;height:46px;border-radius:14px;background:#8e1f47;border:2px solid #1d2420;
 box-shadow:3px 3px 0 #1d2420;display:grid;place-items:center;direction:ltr;white-space:nowrap;
 font-weight:900;font-size:24px;color:#fff;letter-spacing:-2px}
.logo b{color:#f59e2e;font-weight:900}
.brand{font-weight:900;font-size:19px;letter-spacing:2px;line-height:1.2}
.brand small{display:block;color:#4c5a50;font-weight:600;font-size:12px;letter-spacing:0}
.sp{flex:1}.chip{border:2px solid #1d2420;background:#f2f3ec;color:#1d2420;border-radius:999px;
 padding:4px 12px;font-size:12.5px;font-weight:700;white-space:nowrap;box-shadow:2px 2px 0 #1d2420}
.chip i{display:inline-block;width:8px;height:8px;border-radius:50%;background:#5c7a00;margin-inline-end:6px}
h1{font-size:26px;margin:20px 0 2px;font-weight:900}.sub{color:#44534a;margin:0 0 16px}
.hero{background:#202622;color:#f2f3ec;border:2px solid #1d2420;border-radius:28px;
 box-shadow:5px 5px 0 #1d2420;padding:24px;margin-bottom:16px}
.hero .lbl{color:#c8d0c2;font-size:13px}.hero .big{font-size:40px;font-weight:900;line-height:1.25}
.hero .big small{font-size:18px;color:#f59e2e}.hero p{color:#c8d0c2;margin:4px 0 18px}
.hero .rowbtn{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.livestats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:0 0 18px}
.livestats div{background:#2c332e;border:2px solid #c8d0c2;border-radius:16px;padding:10px;text-align:center}
.livestats b{display:block;font-size:21px;color:#f59e2e}.livestats span{font-size:12px;color:#c8d0c2}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:16px}
.tile{border:2px solid #1d2420;border-radius:26px;box-shadow:4px 4px 0 #1d2420;
 padding:18px 8px;text-align:center;text-decoration:none;color:#1d2420;font-weight:800;background:#f2f3ec}
.tile .ic{width:52px;height:52px;margin:0 auto 8px;border-radius:18px;border:2px solid #1d2420;
 background:#e7eadf;display:grid;place-items:center;font-size:24px}
.tile.burg{background:#8e1f47;color:#fff}.tile.burg .ic{background:#f59e2e;color:#1d2420}
.tile.orange{background:#f59e2e}.tile.olive{background:#5c7a00;color:#fff}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.stat{background:#f2f3ec;border:2px solid #1d2420;border-radius:20px;box-shadow:3px 3px 0 #1d2420;padding:16px}
.stat b{font-size:26px;display:block;line-height:1.2}.stat span{color:#5a6a5f;font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.card{background:#f2f3ec;border:2px solid #1d2420;border-radius:24px;box-shadow:4px 4px 0 #1d2420;padding:18px;margin-bottom:14px}
.card h2{font-size:16px;margin:0 0 4px}.card p{color:#5a6a5f;font-size:13px;margin:0 0 14px}
label{display:block;font-size:13px;color:#44534a;font-weight:700;margin-bottom:6px}
input,textarea,select{width:100%;background:#fff;border:2px solid #1d2420;border-radius:14px;
 color:#1d2420;padding:11px 13px;min-height:46px}
input:focus,textarea:focus,select:focus{border-color:#8e1f47;outline:none}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}.row3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
.field{margin-bottom:12px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:46px;
 border-radius:16px;border:2px solid #1d2420;background:#f2f3ec;color:#1d2420;box-shadow:3px 3px 0 #1d2420;
 padding:10px 16px;cursor:pointer;font-weight:800;text-decoration:none}
.btn:active{transform:translate(2px,2px);box-shadow:1px 1px 0 #1d2420}
.btn.primary{background:#f59e2e;color:#1d2420;width:100%}
.btn.burg{background:#8e1f47;color:#fff;width:100%}
.btn.danger{color:#b00020}.btn.sm{white-space:nowrap;min-height:40px;padding:7px 12px;font-size:13px;border-radius:13px}
.qchips{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.qchip{position:relative}
.qchip input{position:absolute;opacity:0;inset:0;cursor:pointer}
.qchip span{display:inline-block;border:2px solid #1d2420;border-radius:999px;padding:7px 16px;
 background:#fff;font-weight:900;direction:ltr;box-shadow:2px 2px 0 #1d2420;cursor:pointer}
.qchip input:checked+span{background:#8e1f47;color:#fff}
.qchip input:focus-visible+span{outline:3px solid #f59e2e;outline-offset:2px}
.search{margin:6px 0 14px}
.user{background:#f2f3ec;border:2px solid #1d2420;border-radius:24px;box-shadow:4px 4px 0 #1d2420;padding:16px 18px;margin-bottom:14px}
.uhead{display:flex;align-items:center;gap:12px}
.avatar{width:46px;height:46px;border-radius:16px;background:#8e1f47;color:#fff;border:2px solid #1d2420;
 display:grid;place-items:center;font-weight:900;font-size:19px;text-transform:uppercase}
.uname{font-weight:900;font-size:16.5px}.umeta{color:#5a6a5f;font-size:12.5px}
.pill{margin-inline-start:auto;border:2px solid #1d2420;border-radius:999px;padding:3px 12px;font-size:12px;font-weight:800;white-space:nowrap}
.pill.on{background:#d9e6b8;color:#3d5200}.pill.off{background:#f3c6d4;color:#8e1f47}
.pill.warn{background:#fde8c8;color:#7a4a00}
.bar{height:12px;background:#fff;border:2px solid #1d2420;border-radius:99px;overflow:hidden;margin:14px 0 8px}
.bar i{display:block;height:100%;background:#5c7a00}
.bar.hot i{background:#f59e2e}.bar.full i{background:#b00020}
.usage{display:flex;justify-content:space-between;color:#5a6a5f;font-size:13px}
.cfg{display:flex;gap:8px;margin-top:12px}.cfg input{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#8e1f47}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.actions form{margin:0}
details.edit{margin-top:12px;border-top:2px dashed #1d2420;padding-top:10px}
details.edit summary{font-weight:900;cursor:pointer;color:#8e1f47}
.empty{border:2px dashed #1d2420;border-radius:24px;padding:38px 20px;text-align:center;color:#44534a;background:#e7eadf}
.login{min-height:100dvh;display:grid;place-items:center;padding:20px}
.login .card{width:min(400px,100%);padding:30px 26px;text-align:center}
.login .logo{width:68px;height:68px;border-radius:20px;font-size:38px;margin:0 auto 16px}
.login h1{margin:0 0 4px;font-size:22px;letter-spacing:2px}
.err{background:#f3c6d4;color:#8e1f47;border:2px solid #8e1f47;border-radius:14px;padding:10px;margin-bottom:12px;font-size:13.5px;font-weight:700}
.okbox{background:#d9e6b8;color:#3d5200;border:2px solid #5c7a00;border-radius:14px;padding:10px;margin-bottom:12px;font-size:13.5px;font-weight:700}
.upd .ver{font-family:ui-monospace,Consolas,monospace;direction:ltr}
.upd.new{border-color:#8e1f47;background:#f7e3ec}
.switch{display:flex;align-items:center;gap:10px;font-weight:800}
.switch input{width:auto;min-height:auto;accent-color:#8e1f47;transform:scale(1.4)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border-bottom:2px solid #d8dccf;padding:7px 6px;text-align:right;vertical-align:top}
th{color:#44534a}.ltr{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:12px}
.logs{max-height:260px;overflow:auto;background:#202622;color:#e7eadf;border:2px solid #1d2420;
 border-radius:16px;padding:12px;font-size:12.5px;direction:ltr;text-align:left;
 font-family:ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.bottomnav{position:fixed;bottom:0;inset-inline:0;z-index:6;background:#f2f3ec;border-top:2px solid #1d2420;
 display:grid;grid-template-columns:repeat(5,1fr);max-width:1080px;margin:auto}
.bottomnav a{padding:12px 2px;text-align:center;text-decoration:none;color:#1d2420;font-weight:800;font-size:12.5px}
.bottomnav a.on{background:#8e1f47;color:#fff}
.toast{position:fixed;bottom:84px;inset-inline:0;margin:auto;width:max-content;max-width:90vw;
 background:#5c7a00;color:#fff;border:2px solid #1d2420;border-radius:999px;padding:10px 20px;
 opacity:0;pointer-events:none;transition:opacity .25s;font-weight:800;z-index:9;box-shadow:3px 3px 0 #1d2420}
.toast.show{opacity:1}
@media(max-width:760px){.stats,.livestats{grid-template-columns:1fr 1fr}.grid,.row3{grid-template-columns:1fr}
 .tiles{grid-template-columns:1fr 1fr}.chip.domain{display:none}h1{font-size:22px}.hero .big{font-size:32px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
"""
JS = """
function copyCfg(btn){var i=btn.parentElement.querySelector('input');i.select();
 (navigator.clipboard?navigator.clipboard.writeText(i.value):Promise.reject())
 .catch(function(){document.execCommand('copy')}).finally(function(){
  var t=document.getElementById('toast');t.classList.add('show');
  setTimeout(function(){t.classList.remove('show')},1800)})}
function filterUsers(q){q=q.trim().toLowerCase();var n=0;
 document.querySelectorAll('.user').forEach(function(c){
  var show=!q||c.dataset.name.indexOf(q)>-1;c.style.display=show?'':'none';if(show)n++});
 var e=document.getElementById('noResult');if(e)e.style.display=n?'none':'block'}
function fmtBytes(n){if(n>1073741824)return (n/1073741824).toFixed(2)+' GB';
 if(n>1048576)return (n/1048576).toFixed(1)+' MB';if(n>1024)return (n/1024).toFixed(0)+' KB';return n+' B'}
async function liveStatus(){try{var r=await fetch('/api/status');if(!r.ok)return;var s=await r.json();
 var set=function(id,v){var e=document.getElementById(id);if(e)e.textContent=v};
 set('ls-sessions',s.sessions);set('ls-streams',s.streams);set('ls-queries',s.queries);
 set('ls-queued',fmtBytes(s.queued_bytes));set('ls-version',s.version);
 set('ls-uptime',Math.floor(s.uptime_s/3600)+'h '+Math.floor(s.uptime_s%3600/60)+'m');
}catch(e){}}
if(document.getElementById('ls-sessions')){liveStatus();setInterval(liveStatus,5000)}
"""

ALL_QTYPES = ['TXT', 'NULL', 'HTTPS', 'SVCB', 'AAAA', 'CNAME', 'MX', 'SRV', 'A']
PRESETS = {
    'balanced': {'label': 'متعادل (پیشنهادی)', 'query_types': ['TXT', 'AAAA', 'HTTPS', 'CNAME', 'MX', 'SRV', 'A'],
                 'dns_tcp': 'auto', 'parallel': 3, 'fec': 4, 'mtu': 110, 'mtu_max': 180},
    'speed': {'label': 'سرعت', 'query_types': ['TXT', 'HTTPS', 'AAAA'],
              'dns_tcp': 'auto', 'parallel': 4, 'fec': 6, 'mtu': 140, 'mtu_max': 200},
    'survival': {'label': 'بقا در اینترنت ملی', 'query_types': ['TXT', 'AAAA', 'CNAME', 'MX', 'A'],
                 'dns_tcp': 'auto', 'parallel': 3, 'fec': 4, 'mtu': 90, 'mtu_max': 140},
    'tcp': {'label': 'فقط TCP/53 (UDP بسته است)', 'query_types': ['TXT', 'AAAA', 'HTTPS'],
            'dns_tcp': 'tcp', 'parallel': 3, 'fec': 4, 'mtu': 120, 'mtu_max': 180},
    'doh': {'label': 'فقط DoH/DoT (پورت ۵۳ ربوده شده)', 'query_types': ['TXT', 'HTTPS'],
            'dns_tcp': 'doh', 'parallel': 2, 'fec': 4, 'mtu': 130, 'mtu_max': 180},
}
DEFAULT_SETTINGS = {
    'query_types': ['TXT', 'AAAA', 'HTTPS', 'CNAME', 'MX', 'SRV', 'A'],
    'dns_tcp': 'auto', 'resolver_mode': 'mixed', 'resolvers_custom': '',
    'mtu': 110, 'mtu_min': 70, 'mtu_max': 180, 'mtu_mode': 'auto',
    'parallel': 3, 'fec': 4, 'hedge_ms': 350, 'keepalive_ms': 15000,
    'compression': True, 'case_randomize': True, 'discovery': False,
    'resume_grace_ms': 20000, 'queue_kb': 512,
    'doh': DEFAULT_DOH, 'dot': DEFAULT_DOT,
}


def engine_settings(db):
    st = dict(DEFAULT_SETTINGS)
    try:
        saved = json.loads(db.get('engine_settings', '') or '{}')
        if isinstance(saved, dict):
            st.update({k: v for k, v in saved.items() if k in DEFAULT_SETTINGS})
    except Exception:
        pass
    return st


def resolvers_for(db, st):
    mode = st.get('resolver_mode', 'mixed')
    if mode == 'ir':
        return list(IR_RESOLVERS)
    if mode == 'global':
        return list(GLOBAL_RESOLVERS)
    if mode == 'custom':
        custom = [r.strip() for r in str(st.get('resolvers_custom', '')).replace(',', '\n').splitlines() if r.strip()]
        return custom or (IR_RESOLVERS + GLOBAL_RESOLVERS)
    try:  # mixed: panel-stored list wins (backward compat), else IR+global
        saved = json.loads(db.get('resolvers', '') or '[]')
        if isinstance(saved, list) and saved:
            return [str(r) for r in saved]
    except Exception:
        pass
    return IR_RESOLVERS + GLOBAL_RESOLVERS


def cfg_for(db, server_pub, user):
    """Build a v3 tirexnet:// config from engine settings + per-user
    overrides. Every new field is optional: v1/v2 app engines ignore what
    they do not know and keep connecting with the same config."""
    st = engine_settings(db)
    over = {}
    try:
        over = json.loads(user.get('cfg') or '{}')
        if not isinstance(over, dict):
            over = {}
    except Exception:
        over = {}
    preset = PRESETS.get(over.get('preset', ''), {})
    cfg = {'v': 3, 'tag': 'tirexnet', 'name': user['name'],
           'domain': db.get('domain', 't.example.com'),
           'pubkey': base64.urlsafe_b64encode(server_pub).decode().rstrip('='),
           'token': user['token'],
           'resolvers': resolvers_for(db, st),
           'query_types': over.get('query_types') or preset.get('query_types') or st['query_types'],
           'mtu': over.get('mtu', preset.get('mtu', st['mtu'])),
           'mtu_min': st['mtu_min'], 'mtu_max': over.get('mtu_max', preset.get('mtu_max', st['mtu_max'])),
           'mtu_mode': st['mtu_mode'],
           'parallel': over.get('parallel', preset.get('parallel', st['parallel'])),
           'hedge_ms': st['hedge_ms'], 'fec': over.get('fec', preset.get('fec', st['fec'])),
           'keepalive_ms': st['keepalive_ms'],
           'doh': st['doh'], 'dot': st['dot'],
           'dns_tcp': over.get('dns_tcp') or preset.get('dns_tcp') or st['dns_tcp'],
           'resolver_mode': st['resolver_mode'],
           'compression': st['compression'], 'case_randomize': st['case_randomize'],
           'discovery': st['discovery'], 'resume_grace_ms': st['resume_grace_ms'],
           'queue_kb': st['queue_kb'], 'mode': 'nin',
           'quota': user['quota'], 'expiry': user['expiry']}
    return normalize_cfg(cfg)


def page(title, body, authed=False, domain=''):
    top = ''
    if authed:
        top = f"""<header class=top><div class=top-in>
        <div class=logo><span>T<b>X</b></span></div>
        <div class=brand>TIREXNET DNS<small>پنل مدیریت کانفیگ</small></div>
        <div class=sp></div>
        <span class="chip domain"><i></i>{html.escape(domain or '—')}</span>
        <a class="btn sm" href=/logout>خروج</a></div></header>"""
    nav = ('<nav class=bottomnav><a class=on href=/>خانه</a><a href=#users>کاربرها</a>'
           '<a href=#create>ساخت کانفیگ</a><a href=#health>سلامت</a>'
           '<a href=#settings>تنظیمات</a></nav>') if authed else ''
    return (f"<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{title}</title><style>{CSS}</style></head><body>{top}{body}"
            f"{nav}<div class=toast id=toast>کپی شد</div><script>{JS}</script></body></html>")


def qchips(selected, name='qtype'):
    sel = set(selected or [])
    out = '<div class=qchips>'
    for q in ALL_QTYPES:
        checked = 'checked' if q in sel else ''
        out += (f"<label class=qchip><input type=checkbox name={name} value={q} {checked}>"
                f"<span>{q}</span></label>")
    return out + '</div>'


def _dns_probe(name, qtype, server, timeout=3.0):
    import random as _r
    txid = _r.randint(0, 65535)
    msg = struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 1)
    for p in name.rstrip('.').split('.'):
        msg += bytes([len(p)]) + p.encode()
    msg += b'\0' + struct.pack('!HH', qtype, 1)
    msg += b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t = time.time()
    try:
        s.sendto(msg, (server, 53))
        data, _ = s.recvfrom(4096)
    finally:
        s.close()
    _tx, flags, _qd, an, ns, _ar = struct.unpack('!HHHHHH', data[:12])
    return {'rcode': flags & 15, 'answers': an, 'authority': ns,
            'ms': int((time.time() - t) * 1000), 'bytes': len(data)}


def delegation_check(domain):
    """Real delegation health: NS/SOA/A of the tunnel zone via two public
    resolvers. Returns rows; errors are shown, never hidden."""
    rows = []
    for server in ('8.8.8.8', '1.1.1.1'):
        for label, qt in (('NS', 2), ('SOA', 6), ('A', 1)):
            try:
                r = _dns_probe(domain, qt, server)
                ok = r['rcode'] == 0 and (r['answers'] > 0 or label == 'A')
                rows.append({'check': f'{label} via {server}', 'ok': ok,
                             'detail': f"rcode={r['rcode']} answers={r['answers']} {r['ms']}ms"})
            except Exception as e:
                rows.append({'check': f'{label} via {server}', 'ok': False,
                             'detail': str(e)[:100]})
    return rows


def connection_test(db, server_pub):
    """End-to-end test with the first enabled user's real config (token
    stays server-side): handshake + SOCKS5 echo through the tunnel."""
    users = [u for u in db.list_users() if u['enabled']]
    if not users:
        return {'ok': False, 'detail': 'کاربر فعالی برای تست وجود ندارد'}
    cfg = cfg_for(db, server_pub, users[0])
    echo = socket.socket(); echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo.bind(('127.0.0.1', 0)); echo.listen(5)
    echo_port = echo.getsockname()[1]

    def loop():
        while True:
            try:
                c, _ = echo.accept()
            except Exception:
                return
            def h(c=c):
                try:
                    while True:
                        d = c.recv(65536)
                        if not d:
                            break
                        c.sendall(d)
                except Exception:
                    pass
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    cl = Client(cfg)
    try:
        t0 = time.time(); info = cl.connect(); hs = time.time() - t0
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0)); srv.listen(5)
        socks_port = srv.getsockname()[1]; srv.close()
        threading.Thread(target=cl.socks5, args=('127.0.0.1', socks_port),
                         daemon=True).start()
        time.sleep(0.3)
        s = socket.create_connection(('127.0.0.1', socks_port), timeout=10)
        s.sendall(b'\x05\x01\x00'); s.recv(2)
        s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + echo_port.to_bytes(2, 'big'))
        rep = b''
        while len(rep) < 10:
            rep += s.recv(10 - len(rep))
        payload = os.urandom(8192)
        threading.Thread(target=lambda: s.sendall(payload), daemon=True).start()
        s.settimeout(90); got = b''; t0 = time.time()
        while len(got) < len(payload):
            d = s.recv(65536)
            if not d:
                break
            got += d
        dt = max(0.1, time.time() - t0)
        st = cl.status()
        return {'ok': got == payload, 'handshake_s': round(hs, 2),
                'echo_bytes': len(got), 'kbps': round(len(payload) / dt / 1024, 1),
                'resolver': st['resolver'], 'transport': st['transport'],
                'qtype': st['qtype'], 'mtu': st['mtu'],
                'compression': st['compression'], 'server_v': info.get('v'),
                'detail': 'handshake + SOCKS5 echo سالم' if got == payload else 'echo ناقص'}
    except Exception as e:
        return {'ok': False, 'detail': str(e)[:200]}
    finally:
        try:
            cl.stop()
        except Exception:
            pass
        try:
            echo.close()
        except Exception:
            pass


def panel_event(db, msg):
    try:
        ev = json.loads(db.get('panel_events', '') or '[]')
    except Exception:
        ev = []
    ev.append({'t': int(time.time()), 'msg': str(msg)[:200]})
    db.set('panel_events', json.dumps(ev[-100:]))


def make_handler(db, server_pub, admin_hash, srv=None):
    sessions = {}       # token -> {'csrf':..., 'exp':...}
    login_fails = {}    # ip -> [timestamps]
    lock = threading.Lock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _session(self):
            for part in self.headers.get('Cookie', '').split(';'):
                part = part.strip()
                if part.startswith('tx_admin='):
                    tok = part[len('tx_admin='):]
                    with lock:
                        sess = sessions.get(tok)
                    if sess and sess['exp'] > time.time():
                        return tok, sess
            return None, None

        def _auth(self):
            return self._session()[1] is not None

        def _csrf(self):
            _tok, sess = self._session()
            return sess['csrf'] if sess else ''

        def _send(self, body, code=200, ctype='text/html; charset=utf-8', extra=None):
            b = body.encode() if isinstance(body, str) else body
            self.send_response(code); self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(b)))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers(); self.wfile.write(b)

        def _redirect(self, to='/#users'):
            self._send(f'<meta http-equiv=refresh content="0;url={to}">')

        def _login(self, err=''):
            e = f"<div class=err>{html.escape(err)}</div>" if err else ''
            self._send(page('ورود — TIREXNET DNS', f"""<main class=login>
            <form class=card method=post action=/login>
            <div class=logo><span>T<b>X</b></span></div><h1>TIREXNET DNS</h1>
            <p>برای مدیریت کاربرها و کانفیگ‌ها وارد شو</p>{e}
            <div class=field style=text-align:right><label>رمز پنل</label>
            <input name=password type=password placeholder='••••••••' autocomplete=current-password required autofocus></div>
            <button class="btn primary">ورود به پنل</button></form></main>"""))

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == '/healthz':
                st = srv.status() if srv is not None else {'version': updater.VERSION}
                st.setdefault('version', updater.VERSION)
                # public health: no session/user detail
                st.pop('session_list', None)
                return self._send(json.dumps(st), ctype='application/json')
            if u.path == '/sub':
                token = parse_qs(u.query).get('token', [''])[0]
                user = db.user_by_token(token)
                if not user:
                    return self._send('not found', 404)
                uri = make_uri(cfg_for(db, server_pub, user))
                return self._send(uri, ctype='text/plain', extra={
                    'Subscription-Userinfo': f"upload=0; download={user['used']}; total={user['quota']}; expire={user['expiry']}",
                    'Profile-Title': 'TIREXNET DNS'})
            if u.path == '/logout':
                tok, _sess = self._session()
                with lock:
                    sessions.pop(tok, None)
                return self._send('<meta http-equiv=refresh content="0;url=/">',
                                  extra={'Set-Cookie': 'tx_admin=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'})
            if not self._auth():
                return self._login()
            if u.path == '/api/status':
                st = srv.status() if srv is not None else {'version': updater.VERSION,
                        'sessions': 0, 'streams': 0, 'queries': 0, 'queued_bytes': 0, 'uptime_s': 0}
                return self._send(json.dumps(st), ctype='application/json')
            if u.path == '/backup.json':
                data = {'kind': 'tirexnet-dns-backup', 'version': updater.VERSION,
                        'exported_at': int(time.time()), 'domain': db.get('domain', ''),
                        'engine_settings': engine_settings(db),
                        'resolvers': db.get('resolvers', '[]'),
                        'users': [{k: usr[k] for k in
                                   ('name', 'token', 'quota', 'used', 'expiry', 'enabled', 'cfg')}
                                  for usr in db.list_users()]}
                panel_event(db, 'backup exported')
                return self._send(json.dumps(data, ensure_ascii=False),
                                  ctype='application/json', extra={
                    'Content-Disposition': 'attachment; filename=tirexnet-dns-backup.json'})
            return self._dashboard(u)

        def _dashboard(self, u):
            csrf = self._csrf()
            hidden = f"<input type=hidden name=csrf value={csrf}>"
            users = db.list_users(); domain = db.get('domain', '')
            st = engine_settings(db)
            active = sum(1 for x in users if x['enabled'])
            total_used = sum(x['used'] for x in users) / 1024 ** 3
            status = srv.status() if srv is not None else {}
            msg = parse_qs(u.query).get('msg', [''])[0]
            err = parse_qs(u.query).get('err', [''])[0]
            banner = ''
            if msg:
                banner += f"<div class=okbox>{html.escape(msg)}</div>"
            if err:
                banner += f"<div class=err>{html.escape(err)}</div>"
            cards = ''
            for usr in users:
                uri = make_uri(cfg_for(db, server_pub, usr))
                sub = f"/sub?token={usr['token']}"
                quota_gb = usr['quota'] / 1024 ** 3; used_gb = usr['used'] / 1024 ** 3
                pct = min(100, used_gb / quota_gb * 100) if quota_gb else 0
                barcls = 'full' if pct >= 100 else ('hot' if pct >= 80 else '')
                exp = time.strftime('%Y-%m-%d', time.localtime(usr['expiry'])) if usr['expiry'] else 'بدون انقضا'
                days_left = ''
                expired = bool(usr['expiry'] and usr['expiry'] < time.time())
                if usr['expiry']:
                    d = max(0, int((usr['expiry'] - time.time()) / 86400))
                    days_left = f" · {d} روز مانده"
                pill = ('<span class="pill off">منقضی</span>' if expired else
                        f"<span class=\"pill {'on' if usr['enabled'] else 'off'}\">"
                        f"{'فعال' if usr['enabled'] else 'خاموش'}</span>")
                try:
                    ucfg = json.loads(usr.get('cfg') or '{}')
                except Exception:
                    ucfg = {}
                usel = ucfg.get('query_types') or PRESETS.get(ucfg.get('preset', ''), {}).get('query_types') or st['query_types']
                utransport = ucfg.get('dns_tcp') or PRESETS.get(ucfg.get('preset', ''), {}).get('dns_tcp') or st['dns_tcp']
                topts = ''.join(
                    f"<option value={v} {'selected' if utransport == v else ''}>{label}</option>"
                    for v, label in (('auto', 'خودکار UDP→TCP→DoH/DoT'), ('udp', 'فقط UDP/53'),
                                     ('tcp', 'فقط TCP/53'), ('doh', 'فقط DoH'), ('dot', 'فقط DoT')))
                cards += f"""<article class=user data-name="{html.escape(usr['name'].lower())}">
                 <div class=uhead><div class=avatar>{html.escape(usr['name'][:1] or '?')}</div>
                 <div><div class=uname>{html.escape(usr['name'])}</div>
                 <div class=umeta>#{usr['id']} · انقضا {exp}{days_left}</div></div>{pill}</div>
                 <div class="bar {barcls}"><i style="width:{pct:.0f}%"></i></div>
                 <div class=usage><span>{used_gb:.2f} گیگ مصرف شده</span>
                 <span>{(f'{quota_gb:.0f} گیگ' if quota_gb else 'نامحدود')}</span></div>
                 <div class=cfg><input readonly value="{html.escape(uri)}" onclick=this.select() aria-label='کانفیگ tirexnet'>
                 <button class="btn sm" type=button onclick=copyCfg(this)>کپی کانفیگ</button></div>
                 <div class=cfg><input readonly value="{html.escape(sub)}" onclick=this.select() aria-label='لینک اشتراک'>
                 <button class="btn sm" type=button onclick=copyCfg(this)>کپی اشتراک</button></div>
                 <div class=actions>
                 <form method=post action=/toggle>{hidden}<input type=hidden name=id value={usr['id']}>
                 <button class="btn sm">{'خاموش کن' if usr['enabled'] else 'روشن کن'}</button></form>
                 <form method=post action=/reset>{hidden}<input type=hidden name=id value={usr['id']}>
                 <button class="btn sm">ریست مصرف</button></form>
                 <form method=post action=/delete onsubmit="return confirm('کاربر حذف شود؟')">{hidden}
                 <input type=hidden name=id value={usr['id']}>
                 <button class="btn sm danger">حذف کاربر</button></form></div>
                 <details class=edit><summary>ویرایش حجم / انقضا / تنظیمات کانفیگ</summary>
                 <form method=post action=/edit style=margin-top:12px>{hidden}
                 <input type=hidden name=id value={usr['id']}>
                 <div class=row3>
                  <div class=field><label>نام</label><input name=name value="{html.escape(usr['name'])}"></div>
                  <div class=field><label>حجم (گیگ، ۰=نامحدود)</label>
                   <input name=gb type=number min=0 step=any value="{quota_gb:g}"></div>
                  <div class=field><label>تمدید از امروز (روز، خالی=بدون تغییر)</label>
                   <input name=days type=number min=0 placeholder='مثلاً 30'></div>
                 </div>
                 <label>Query Type های این کانفیگ</label>{qchips(usel)}
                 <div class=field><label>ترنسپورت</label><select name=dns_tcp>{topts}</select></div>
                 <button class="btn primary">ذخیره ویرایش</button></form></details></article>"""
            if not users:
                cards = '<div class=empty>هنوز کاربری ساخته نشده.<br>از فرم ساخت، اولین کاربر و کانفیگ tirexnet رو بساز.</div>'
            # update card
            try:
                upd = json.loads(db.get('update_info', '') or '{}')
            except Exception:
                upd = {}
            auto = db.get('auto_update', '0') == '1'
            upd_banner = ''
            if upd.get('update_available'):
                upd_banner = f"""<div class="card upd new"><h2>نسخه جدید آماده است</h2>
                <p>نسخه فعلی <span class=ver>{updater.VERSION}</span> ← جدید
                <span class=ver>{html.escape(upd.get('latest', ''))}</span>
                {html.escape(upd.get('message', ''))}</p>
                <form method=post action=/update/apply
                 onsubmit="return confirm('آپدیت نصب و سرویس ری‌استارت شود؟ بکاپ دیتابیس اول گرفته می‌شود.')">{hidden}
                <button class="btn burg">نصب آپدیت و ری‌استارت</button></form></div>"""
            # health / tests results
            def saved_json(key):
                try:
                    return json.loads(db.get(key, '') or 'null')
                except Exception:
                    return None
            deleg = saved_json('last_delegation') or []
            scan = saved_json('last_scan') or []
            conn = saved_json('last_conn_test') or {}
            deleg_rows = ''.join(
                f"<tr><td class=ltr>{html.escape(r['check'])}</td>"
                f"<td>{'سالم' if r['ok'] else 'مشکل'}</td>"
                f"<td class=ltr>{html.escape(r['detail'])}</td></tr>" for r in deleg)
            scan_rows = ''.join(
                f"<tr><td class=ltr>{html.escape(str(r[0]))}</td>"
                f"<td>{'سالم' if r[1] else 'خراب'}</td><td>{r[2]}s</td>"
                f"<td class=ltr>{html.escape(str(r[3]))}</td></tr>" for r in scan[:15])
            sess_rows = ''.join(
                f"<tr><td>{html.escape(x['user'])}</td><td>{x['streams']}</td>"
                f"<td>{x['last_seen_s']}s پیش</td><td>{x['queries']}</td>"
                f"<td>{'روشن' if x['compression'] else 'خاموش'}</td></tr>"
                for x in status.get('session_list', []))
            logs = []
            if srv is not None:
                logs += [f"{time.strftime('%H:%M:%S', time.localtime(x['t']))} [{x['level']}] {x['msg']}"
                         for x in srv.logs[-40:]]
            try:
                ev = json.loads(db.get('panel_events', '') or '[]')
            except Exception:
                ev = []
            logs += [f"{time.strftime('%H:%M:%S', time.localtime(x['t']))} [panel] {x['msg']}"
                     for x in ev[-20:]]
            preset_opts = ''.join(
                f"<option value={k}>{v['label']}</option>" for k, v in PRESETS.items())
            transport_opts = ''.join(
                f"<option value={v} {'selected' if st['dns_tcp'] == v else ''}>{label}</option>"
                for v, label in (('auto', 'خودکار UDP→TCP/53→DoH/DoT'), ('udp', 'فقط UDP/53'),
                                 ('tcp', 'فقط TCP/53'), ('doh', 'فقط DoH'), ('dot', 'فقط DoT')))
            resolver_opts = ''.join(
                f"<option value={v} {'selected' if st['resolver_mode'] == v else ''}>{label}</option>"
                for v, label in (('mixed', 'ترکیبی داخلی + خارجی'), ('ir', 'فقط داخلی (ایران)'),
                                 ('global', 'فقط خارجی'), ('custom', 'دستی')))
            body = f"""<main class=wrap>
            <h1>سلام، ادمین</h1><p class=sub>موتور، کاربرها و سلامت TIREXNET DNS در یک جا.
            هیچ تونل DNSای «غیرقابل فیلتر» نیست؛ این پنل مسیر سالم رو پیدا و نگه می‌داره.</p>
            {banner}
            <section class=hero><div class=lbl>مصرف کل کاربران</div>
             <div class=big>{total_used:.1f} <small>گیگ</small></div>
             <p>{len(users)} کاربر · {active} فعال · دامنه <span dir=ltr>{html.escape(domain or '—')}</span>
             · نسخه موتور <span id=ls-version dir=ltr>{html.escape(str(status.get('version', updater.VERSION)))}</span></p>
             <div class=livestats>
              <div><b id=ls-sessions>{status.get('sessions', 0)}</b><span>سشن زنده</span></div>
              <div><b id=ls-streams>{status.get('streams', 0)}</b><span>استریم باز</span></div>
              <div><b id=ls-queries>{status.get('queries', 0)}</b><span>کوئری DNS</span></div>
              <div><b id=ls-queued>—</b><span>صف downstream</span></div>
             </div>
             <div class=rowbtn><a class="btn primary" href=#create>ساخت کانفیگ</a>
             <a class=btn href=#health>تست سلامت</a></div></section>
            <section class=tiles>
             <a class="tile burg" href=#create><div class=ic>▦</div>ساخت کاربر</a>
             <a class=tile href=#users><div class=ic>☰</div>کاربرها</a>
             <a class="tile orange" href=#health><div class=ic>♥</div>سلامت و تست</a>
             <a class="tile olive" href=#settings><div class=ic>⚙</div>تنظیمات موتور</a>
            </section>
            {upd_banner}
            <section class=grid>
             <form class=card id=create method=post action=/add>{hidden}
              <h2>ساخت کاربر + کانفیگ</h2>
              <p>کانفیگ tirexnet با تنظیمات انتخابی بلافاصله آماده کپی است.</p>
              <div class=field><label>نام کاربر</label><input name=name required placeholder='مثلاً ali'></div>
              <div class=row>
               <div class=field><label>حجم (گیگ)</label><input name=gb type=number min=0 step=any value=50></div>
               <div class=field><label>مدت (روز)</label><input name=days type=number min=0 value=30></div>
              </div>
              <div class=field><label>پریست مقاومت/سرعت</label>
               <select name=preset>{preset_opts}</select></div>
              <label>Query Type ها (دکمه‌ای؛ خالی = پریست)</label>{qchips([])}
              <div class=field><label>ترنسپورت (خالی = پریست)</label>
               <select name=dns_tcp><option value='' selected>پریست</option>
               <option value=auto>خودکار UDP→TCP/53→DoH/DoT</option><option value=udp>فقط UDP/53</option>
               <option value=tcp>فقط TCP/53</option><option value=doh>فقط DoH</option>
               <option value=dot>فقط DoT</option></select></div>
              <button class="btn primary">ساخت کاربر + کانفیگ</button></form>
             <section class=card id=health><h2>سلامت دامنه و موتور</h2>
              <p>Delegation دامنه، رزولورهای سالم و تست واقعی handshake + SOCKS5.
              نتیجه‌ها ذخیره می‌شن و خطا پنهان نمی‌شه.</p>
              <div class=row>
               <form method=post action=/test/delegation>{hidden}
                <button class="btn primary">چک delegation</button></form>
               <form method=post action=/test/scan>{hidden}
                <button class="btn primary">اسکن رزولورها</button></form>
              </div>
              <form method=post action=/test/connection style=margin-top:10px>{hidden}
               <button class="btn burg">تست اتصال واقعی (handshake + SOCKS5)</button></form>
              {f"<div class={'okbox' if conn.get('ok') else 'err'} style=margin-top:12px>آخرین تست: {html.escape(str(conn.get('detail','')))} · سرعت {conn.get('kbps','—')} KB/s · رزولور <span dir=ltr>{html.escape(str(conn.get('resolver','—')))}</span> · {html.escape(str(conn.get('transport','—')))} · MTU {conn.get('mtu','—')}</div>" if conn else ''}
              {f"<table><tr><th>چک</th><th>وضعیت</th><th>جزئیات</th></tr>{deleg_rows}</table>" if deleg_rows else ''}
              {f"<table><tr><th>رزولور</th><th>وضعیت</th><th>RTT</th><th>مسیر</th></tr>{scan_rows}</table>" if scan_rows else ''}
             </section>
            </section>
            <section class=card><h2>سشن‌های زنده موتور</h2>
             <p>آپتایم موتور: <span id=ls-uptime dir=ltr>—</span> ·
             خطا: {status.get('errors', 0)} · دراپ زیر فشار: {status.get('dropped', 0)} ·
             rate-limit: {status.get('rate_limited', 0)}</p>
             {f"<table><tr><th>کاربر</th><th>استریم</th><th>آخرین فعالیت</th><th>کوئری</th><th>فشرده‌سازی</th></tr>{sess_rows}</table>" if sess_rows else '<p>سشن زنده‌ای نیست.</p>'}
            </section>
            <form class=card id=settings method=post action=/settings>{hidden}
             <h2>تنظیمات کامل موتور</h2>
             <p>روی کانفیگ‌های جدید و اشتراک‌ها اعمال می‌شه؛ کانفیگ فعلی کاربرها همچنان کار می‌کنه.</p>
             <div class=row>
              <div class=field><label>دامنه تونل (NS به این سرور)</label>
               <input name=domain dir=ltr style=text-align:left value="{html.escape(domain)}" placeholder='t.example.com'></div>
              <div class=field><label>رزولورها</label><select name=resolver_mode>{resolver_opts}</select></div>
             </div>
             <div class=field><label>رزولور دستی (هر خط یکی، فقط حالت دستی)</label>
              <textarea name=resolvers_custom dir=ltr rows=3>{html.escape(str(st['resolvers_custom']))}</textarea></div>
             <label>Query Type های پیش‌فرض کانفیگ</label>{qchips(st['query_types'])}
             <div class=row3>
              <div class=field><label>ترنسپورت</label><select name=dns_tcp>{transport_opts}</select></div>
              <div class=field><label>MTU شروع</label><input name=mtu type=number min=50 max=220 value={st['mtu']}></div>
              <div class=field><label>MTU حداکثر</label><input name=mtu_max type=number min=50 max=220 value={st['mtu_max']}></div>
              <div class=field><label>MTU حداقل</label><input name=mtu_min type=number min=50 max=220 value={st['mtu_min']}></div>
              <div class=field><label>مسیر موازی (parallel)</label><input name=parallel type=number min=1 max=6 value={st['parallel']}></div>
              <div class=field><label>FEC (۰=خاموش)</label><input name=fec type=number min=0 max=16 value={st['fec']}></div>
              <div class=field><label>Keepalive (ms)</label><input name=keepalive_ms type=number min=2000 max=120000 value={st['keepalive_ms']}></div>
              <div class=field><label>مهلت resume سشن (ms)</label><input name=resume_grace_ms type=number min=0 max=120000 value={st['resume_grace_ms']}></div>
              <div class=field><label>صف ارسال (KB)</label><input name=queue_kb type=number min=64 max=8192 value={st['queue_kb']}></div>
             </div>
             <div class=row>
              <label class=switch><input type=checkbox name=compression value=1 {'checked' if st['compression'] else ''}> فشرده‌سازی مذاکره‌ای</label>
              <label class=switch><input type=checkbox name=case_randomize value=1 {'checked' if st['case_randomize'] else ''}> تصادفی‌سازی حروف QNAME (0x20)</label>
              <label class=switch><input type=checkbox name=discovery value=1 {'checked' if st['discovery'] else ''}> کشف رزولور در اپ</label>
              <label class=switch><input type=checkbox name=mtu_fixed value=1 {'checked' if st['mtu_mode'] == 'fixed' else ''}> MTU ثابت (بدون تطبیق)</label>
             </div>
             <button class="btn primary" style=margin-top:12px>ذخیره تنظیمات موتور</button></form>
            <section class=grid>
             <section class="card upd" id=update><h2>آپدیت پنل و موتور</h2>
              <p>مثل 3x-ui و پاسارگاد: چک از گیت‌هاب، بکاپ دیتابیس، نصب و ری‌استارت سرویس.
              نسخه فعلی: <span class=ver>{updater.VERSION}</span></p>
              <div class=row>
               <form method=post action=/update/check>{hidden}
                <button class="btn primary">چک کردن آپدیت</button></form>
               <form method=post action=/update/toggle>{hidden}<label class=switch>
                <input type=checkbox name=auto value=1 {'checked' if auto else ''} onchange=this.form.submit()>
                آپدیت خودکار (هر ۶ ساعت)</label></form>
              </div></section>
             <section class=card><h2>بکاپ و بازیابی</h2>
              <p>بکاپ شامل توکن کاربرهاست؛ مثل رمز نگهش دار. بازیابی کاربرهای هم‌نام را به‌روز می‌کند.</p>
              <a class="btn primary" href=/backup.json>دانلود بکاپ JSON</a>
              <form method=post action=/backup/import style=margin-top:12px>{hidden}
               <div class=field><label>متن بکاپ JSON</label>
                <textarea name=backup dir=ltr rows=4 placeholder='{{"kind":"tirexnet-dns-backup",...}}'></textarea></div>
               <button class="btn burg">بازیابی از بکاپ</button></form></section>
            </section>
            <section class=card><h2>لاگ موتور و پنل</h2>
             <p>آخرین رویدادها و خطاها، بدون توکن و رمز.</p>
             <div class=logs>{html.escape(chr(10).join(logs) or 'log empty')}</div></section>
            <div id=users></div>
            <input class=search type=search placeholder='جستجوی کاربر…' oninput=filterUsers(this.value) aria-label='جستجوی کاربر'>
            {cards}
            <div class=empty id=noResult style=display:none>کاربری با این اسم پیدا نشد.</div>
            </main>"""
            self._send(page('TIREXNET DNS — پنل', body, authed=True, domain=domain))

        def do_POST(self):
            ln = int(self.headers.get('Content-Length', 0))
            if ln > 2 * 1024 * 1024:
                return self._send('too large', 413)
            form = parse_qs(self.rfile.read(ln).decode(errors='replace'))
            g = lambda k, d='': form.get(k, [d])[0]
            if self.path == '/login':
                ip = self.client_address[0]
                now = time.time()
                with lock:
                    fails = [t for t in login_fails.get(ip, []) if now - t < 300]
                    login_fails[ip] = fails
                if len(fails) >= 8:
                    return self._login('تلاش زیاد؛ چند دقیقه صبر کن.')
                h = hashlib.sha256(g('password').encode()).hexdigest()
                if hmac.compare_digest(h, admin_hash):
                    tok = secrets.token_urlsafe(32)
                    with lock:
                        sessions[tok] = {'csrf': secrets.token_urlsafe(24),
                                         'exp': now + 7 * 86400}
                        login_fails.pop(ip, None)
                    return self._send('<meta http-equiv=refresh content="0;url=/">',
                                      extra={'Set-Cookie': f'tx_admin={tok}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800'})
                with lock:
                    login_fails.setdefault(ip, []).append(now)
                panel_event(db, f'failed panel login from {ip}')
                return self._login('رمز اشتباه است، دوباره تلاش کن.')
            if not self._auth():
                return self._send('login', 403)
            if not hmac.compare_digest(g('csrf'), self._csrf()):
                return self._send('csrf', 403)
            try:
                return self._post_action(g, form)
            except Exception as e:
                panel_event(db, f'panel error {self.path}: {e}')
                return self._redirect('/?err=' + html.escape(str(e)[:160]))

        def _post_action(self, g, form):
            if self.path == '/add':
                name = g('name').strip()
                if not name:
                    return self._redirect('/?err=نام کاربر خالی است')
                if any(u['name'] == name for u in db.list_users()):
                    return self._redirect('/?err=این نام قبلاً ساخته شده')
                token = db.add_user(name, float(g('gb', '0') or 0), int(g('days', '0') or 0))
                user = db.user_by_token(token)
                over = {'preset': g('preset', 'balanced')}
                qts = [q for q in form.get('qtype', []) if q in QTYPES]
                if qts:
                    over['query_types'] = qts
                if g('dns_tcp'):
                    over['dns_tcp'] = g('dns_tcp')
                db.update(user['id'], cfg=json.dumps(over))
                panel_event(db, f'user created: {name} preset={over["preset"]}')
                return self._redirect('/#users')
            if self.path == '/edit':
                uid = int(g('id'))
                kw = {}
                if g('name').strip():
                    kw['name'] = g('name').strip()
                if g('gb') != '':
                    kw['quota'] = int(float(g('gb')) * 1024 ** 3)
                if g('days'):
                    kw['expiry'] = int(time.time()) + int(g('days')) * 86400
                qts = [q for q in form.get('qtype', []) if q in QTYPES]
                over = {'query_types': qts, 'dns_tcp': g('dns_tcp', 'auto')}
                kw['cfg'] = json.dumps(over)
                db.update(uid, **kw)
                panel_event(db, f'user edited: #{uid}')
                return self._redirect('/#users')
            if self.path == '/delete':
                db.delete(int(g('id'))); panel_event(db, f"user deleted: #{g('id')}")
                return self._redirect('/#users')
            if self.path == '/reset':
                db.update(int(g('id')), used=0); panel_event(db, f"usage reset: #{g('id')}")
                return self._redirect('/#users')
            if self.path == '/toggle':
                uid = int(g('id'))
                u = [x for x in db.list_users() if x['id'] == uid][0]
                db.update(uid, enabled=0 if u['enabled'] else 1)
                panel_event(db, f"user toggled: #{uid}")
                return self._redirect('/#users')
            if self.path == '/settings':
                st = engine_settings(db)
                qts = [q for q in form.get('qtype', []) if q in QTYPES]
                if qts:
                    st['query_types'] = qts
                st['dns_tcp'] = g('dns_tcp', 'auto')
                st['resolver_mode'] = g('resolver_mode', 'mixed')
                st['resolvers_custom'] = g('resolvers_custom', '')
                for k in ('mtu', 'mtu_min', 'mtu_max', 'parallel', 'fec',
                          'keepalive_ms', 'resume_grace_ms', 'queue_kb'):
                    try:
                        st[k] = int(g(k, str(st[k])))
                    except Exception:
                        pass
                st['compression'] = bool(g('compression'))
                st['case_randomize'] = bool(g('case_randomize'))
                st['discovery'] = bool(g('discovery'))
                st['mtu_mode'] = 'fixed' if g('mtu_fixed') else 'auto'
                db.set('engine_settings', json.dumps(st))
                new_domain = g('domain').strip().strip('.').lower()
                if new_domain:
                    db.set('domain', new_domain)
                    if srv is not None:
                        srv.domain = new_domain
                        srv.log('info', f'domain changed to {new_domain}')
                panel_event(db, 'engine settings saved')
                return self._redirect('/#settings')
            if self.path == '/test/delegation':
                rows = delegation_check(db.get('domain', ''))
                db.set('last_delegation', json.dumps(rows))
                panel_event(db, 'delegation check: %d/%d ok' %
                            (sum(1 for r in rows if r['ok']), len(rows)))
                return self._redirect('/#health')
            if self.path == '/test/scan':
                st = engine_settings(db)
                rows = scan_resolvers(db.get('domain', ''),
                                      resolvers_for(db, st), timeout=2.5,
                                      qtypes=st['query_types'][:2])
                db.set('last_scan', json.dumps(rows))
                panel_event(db, 'resolver scan: %d/%d ok' %
                            (sum(1 for r in rows if r[1]), len(rows)))
                return self._redirect('/#health')
            if self.path == '/test/connection':
                res = connection_test(db, server_pub)
                db.set('last_conn_test', json.dumps(res))
                panel_event(db, 'connection test ok=%s %s' % (res.get('ok'), res.get('detail', '')))
                return self._redirect('/#health')
            if self.path == '/backup/import':
                data = json.loads(g('backup'))
                if data.get('kind') != 'tirexnet-dns-backup':
                    return self._redirect('/?err=فایل بکاپ معتبر نیست')
                if data.get('domain'):
                    db.set('domain', data['domain'])
                    if srv is not None:
                        srv.domain = data['domain']
                if isinstance(data.get('engine_settings'), dict):
                    db.set('engine_settings', json.dumps(data['engine_settings']))
                existing = {u['name']: u for u in db.list_users()}
                for usr in data.get('users', []):
                    if usr['name'] in existing:
                        db.update(existing[usr['name']]['id'], quota=usr['quota'],
                                  used=usr['used'], expiry=usr['expiry'],
                                  enabled=usr['enabled'], cfg=usr.get('cfg', ''))
                    else:
                        token = db.add_user(usr['name'], usr['quota'] / 1024 ** 3, 0)
                        u = db.user_by_token(token)
                        with db.lock:
                            db.db.execute('UPDATE users SET token=?,used=?,expiry=?,enabled=?,cfg=? WHERE id=?',
                                          (usr['token'], usr['used'], usr['expiry'],
                                           usr['enabled'], usr.get('cfg', ''), u['id']))
                            db.db.commit()
                panel_event(db, 'backup restored')
                return self._redirect('/#users')
            if self.path == '/update/check':
                db.set('update_info', json.dumps(updater.check_update()))
                return self._redirect('/#update')
            if self.path == '/update/toggle':
                db.set('auto_update', '1' if g('auto') else '0')
                return self._redirect('/#update')
            if self.path == '/update/apply':
                ok, log = updater.apply_update(getattr(db, 'path', None))
                db.set('update_info', json.dumps({'update_available': False, 'message': log[-200:]}))
                panel_event(db, f'update apply ok={ok}')
                return self._redirect('/#update')
            return self._redirect('/')

    return H


def serve_panel(db, server_pub, host, port, admin_password, srv=None):
    threading.Thread(target=updater.auto_update_loop,
                     args=(db, getattr(db, 'path', None)), daemon=True).start()
    admin_hash = hashlib.sha256(admin_password.encode()).hexdigest()
    ThreadingHTTPServer((host, port),
                        make_handler(db, server_pub, admin_hash, srv)).serve_forever()
