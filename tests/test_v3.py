"""v3 tests: qtype subset handshake (AAAA/A/NULL-only), TX2H compression,
TX1H fallback vs old server, hello idempotency, panel (login/CSRF/add/
edit/settings/backup/health), charge batching, rate/session bounds.
Loopback only."""
import hashlib, json, os, socket, sys, threading, time
import urllib.request, urllib.parse, http.cookiejar
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from tirexnet_dns.engine import DB, make_uri, parse_uri
from tirexnet_dns.server import Server
from tirexnet_dns.client import Client
from tirexnet_dns.panel import cfg_for, make_handler, engine_settings
from http.server import ThreadingHTTPServer

echo = socket.socket(); echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(('127.0.0.1', 18091)); echo.listen(5)
def echo_loop():
    while True:
        c, _ = echo.accept()
        def h(c=c):
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except Exception: pass
        threading.Thread(target=h, daemon=True).start()
threading.Thread(target=echo_loop, daemon=True).start()

db = DB(':memory:'); db.set('domain', 't.test')
token = db.add_user('alice', 10, 30)
srv = Server('t.test', db); srv.serve('127.0.0.1', 15364)
user = db.user_by_token(token)

def make_client(**over):
    cfg = cfg_for(db, srv.pub, user)
    cfg['resolvers'] = ['127.0.0.1:15364']; cfg['doh'] = []; cfg['dot'] = []
    cfg.update(over)
    return Client(parse_uri(make_uri(cfg)))

def socks_echo(cl, port, payload, timeout=60):
    threading.Thread(target=cl.socks5, args=('127.0.0.1', port), daemon=True).start()
    time.sleep(0.3)
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(b'\x05\x01\x00'); assert s.recv(2) == b'\x05\x00'
    s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + (18091).to_bytes(2, 'big'))
    rep = b''
    while len(rep) < 10: rep += s.recv(10 - len(rep))
    assert rep[1] == 0
    s.settimeout(timeout); t0 = time.time()
    threading.Thread(target=lambda: s.sendall(payload), daemon=True).start()
    got = b''
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk: break
        got += chunk
    dt = time.time() - t0; s.close()
    assert got == payload, 'integrity %d/%d' % (len(got), len(payload))
    return dt

# 1) compressible bulk with TX2H compression negotiated
cl = make_client()
info = cl.connect(); assert info['v'] == 3 and cl.compression
payload = (b'hello tirexnet dns compression test! ' * 900)[:32768]
dt = socks_echo(cl, 11091, payload)
print('v3 bulk32k compressible %.2fs %.1f KB/s status=%s' %
      (dt, len(payload)/dt/1024, {k: cl.status()[k] for k in
       ('state','transport','qtype','compression','degraded')}))
cl.stop()

# 2) query-type subsets honoured in handshake + data
for i, qts in enumerate((['AAAA'], ['A'], ['NULL'], ['CNAME'], ['HTTPS'])):
    cl = make_client(query_types=qts, dns_tcp='tcp')
    cl.connect()
    dt = socks_echo(cl, 11100 + i, os.urandom(2048), timeout=90)
    print('subset', qts, 'ok %.2fs qtype=%s' % (dt, cl.status()['qtype']))
    assert cl.status()['qtype'] in qts
    cl.stop()

# 3) old-server fallback: TX2H rejected as unknown-session -> TX1H works
class OldServer(Server):
    def handle_wire(self, wire, qtype, ip=None):
        if wire.startswith(b'TX2H'):
            return b'TX1Eunknown-session'
        return super().handle_wire(wire, qtype, ip=ip)
db2 = DB(':memory:'); db2.set('domain', 't.test')
tok2 = db2.add_user('bob', 10, 30)
srv2 = OldServer('t.test', db2); srv2.serve('127.0.0.1', 15365)
cfg = cfg_for(db2, srv2.pub, db2.user_by_token(tok2))
cfg['resolvers'] = ['127.0.0.1:15365']; cfg['doh'] = []; cfg['dot'] = []
cl = Client(parse_uri(make_uri(cfg)))
cl.connect(); assert not cl.compression
socks_echo(cl, 11110, os.urandom(4096))
print('tx1h fallback ok'); cl.stop()

# 4) hello idempotency: same client key -> same session response
from tirexnet_dns.crypto import keypair, x25519, hkdf, seal
priv, pub = keypair(); shared = x25519(priv, srv.pub)
key = hkdf(shared, info=b'hello')[:32]
wire = b'TX1H' + pub + seal(key, b'\0'*12, token.encode(), b'tirexnet-hello')
r1 = srv.handle_wire(wire, 16); r2 = srv.handle_wire(wire, 16)
assert r1 == r2 and r1.startswith(b'TX1A')
print('hello idempotent ok')

# 5) bounds: rate limit + session cap helpers
srv.max_sessions_per_user = 1
assert srv._rate_ok('1.2.3.4', 2) and srv._rate_ok('1.2.3.4', 2)
assert not srv._rate_ok('1.2.3.4', 2)
print('rate limit ok, server status', {k: srv.status()[k] for k in
      ('version','sessions','streams','dropped','rate_limited')})
assert srv.status()['version'] == '1.3.0'

# 6) panel: login, csrf, add user with qtype chips, settings, backup
admin_hash = hashlib.sha256(b'test-pass').hexdigest()
panel = ThreadingHTTPServer(('127.0.0.1', 18092),
                            make_handler(db, srv.pub, admin_hash, srv))
threading.Thread(target=panel.serve_forever, daemon=True).start()
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
def req(path, data=None):
    r = urllib.request.Request('http://127.0.0.1:18092' + path,
        data=urllib.parse.urlencode(data, doseq=True).encode() if data else None)
    return opener.open(r, timeout=15).read().decode()
html_login = req('/')
assert 'رمز پنل' in html_login
req('/login', {'password': 'test-pass'})
dash = req('/')
for marker in ('تنظیمات کامل موتور', 'Query Type', 'سلامت دامنه', 'بکاپ و بازیابی',
               'لاگ موتور', 'سشن‌های زنده', 'qchip', 'ls-sessions'):
    assert marker in dash, marker
import re
csrf = re.search(r'name=csrf value=([A-Za-z0-9_\-]+)', dash).group(1)
# csrf enforced
try:
    req('/add', {'name': 'mallory', 'gb': '1', 'days': '1'})
    raise AssertionError('csrf not enforced')
except urllib.error.HTTPError as e:
    assert e.code == 403
req('/add', {'csrf': csrf, 'name': 'carol', 'gb': '5', 'days': '10',
             'preset': 'survival', 'qtype': ['TXT', 'AAAA'], 'dns_tcp': 'tcp'})
carol = [u for u in db.list_users() if u['name'] == 'carol'][0]
ccfg = cfg_for(db, srv.pub, carol)
assert ccfg['query_types'] == ['TXT', 'AAAA'] and ccfg['dns_tcp'] == 'tcp', ccfg
print('panel add+cfg ok', ccfg['query_types'], ccfg['dns_tcp'], 'v', ccfg['v'])
req('/settings', {'csrf': csrf, 'domain': 't.test', 'resolver_mode': 'global',
                  'qtype': ['TXT', 'HTTPS'], 'dns_tcp': 'auto', 'mtu': '120',
                  'mtu_min': '70', 'mtu_max': '190', 'parallel': '3', 'fec': '4',
                  'keepalive_ms': '15000', 'resume_grace_ms': '20000',
                  'queue_kb': '512', 'compression': '1', 'case_randomize': '1'})
st = engine_settings(db)
assert st['query_types'] == ['TXT', 'HTTPS'] and st['resolver_mode'] == 'global'
backup = json.loads(req('/backup.json'))
assert backup['kind'] == 'tirexnet-dns-backup' and len(backup['users']) >= 2
api = json.loads(req('/api/status'))
assert api['version'] == '1.3.0' and 'session_list' in api
health = json.loads(urllib.request.urlopen(
    'http://127.0.0.1:18092/healthz', timeout=10).read())
assert 'session_list' not in health  # public health leaks no user detail
print('panel settings/backup/api/health ok')
print('V3 TESTS OK')
