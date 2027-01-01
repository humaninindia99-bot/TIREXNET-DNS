"""Live test ON the VPS (token stays server-side, never printed):
handshake + SOCKS5 echo via global resolvers, DoH-only, DoT-only and an
AAAA-only query-type subset, against the real t.hrm.qzz.io delegation."""
import os, socket, sys, threading, time, base64
sys.path.insert(0, os.environ.get('TIREXNET_APP', '/opt/tirexnet-dns/app'))
from tirexnet_dns.engine import DB, make_uri, parse_uri
from tirexnet_dns.client import Client, scan_resolvers
from tirexnet_dns.panel import cfg_for, delegation_check
from tirexnet_dns.crypto import x25519

db = DB('/opt/tirexnet-dns/db.sqlite')
domain = db.get('domain'); print('domain', domain)
priv = base64.b64decode(db.get('server_priv'))
pub = x25519(priv, (9).to_bytes(32, 'little'))
users = [u for u in db.list_users() if u['enabled']]
print('enabled users', len(users))
if not users:
    print('NO USER'); sys.exit(2)
cfg = cfg_for(db, pub, users[0])
print('cfg v', cfg['v'], 'parallel', cfg['parallel'], 'fec', cfg['fec'],
      'qtypes', cfg['query_types'], 'compression', cfg['compression'])
print('delegation', delegation_check(domain))

echo = socket.socket(); echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(('127.0.0.1', 18296)); echo.listen(5)
def loop():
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
threading.Thread(target=loop, daemon=True).start()

cases = [
    ('global-resolvers', {'resolvers': ['8.8.8.8', '1.1.1.1', '9.9.9.9', '8.8.4.4', '1.0.0.1']}),
    ('doh-only', {'dns_tcp': 'doh', 'resolvers': ['127.0.0.1:9']}),
    ('dot-only', {'dns_tcp': 'dot', 'resolvers': ['127.0.0.1:9']}),
    ('aaaa-subset', {'query_types': ['AAAA'],
                     'resolvers': ['8.8.8.8', '1.1.1.1']}),
]
for idx, (label, over) in enumerate(cases):
    c = dict(cfg); c.update(over)
    cl = Client(parse_uri(make_uri(c)))
    t0 = time.time(); info = cl.connect()
    print(label, 'handshake ok v', info.get('v'), 'dt', round(time.time() - t0, 2),
          'compression', cl.compression)
    threading.Thread(target=cl.socks5, args=('127.0.0.1', 19296 + idx),
                     daemon=True).start(); time.sleep(.3)
    s = socket.create_connection(('127.0.0.1', 19296 + idx), timeout=10)
    s.sendall(b'\x05\x01\x00'); s.recv(2)
    s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + (18296).to_bytes(2, 'big'))
    rep = b''
    while len(rep) < 10: rep += s.recv(10 - len(rep))
    payload = os.urandom(8192)
    threading.Thread(target=lambda: s.sendall(payload), daemon=True).start()
    s.settimeout(90); got = b''; t0 = time.time()
    while len(got) < len(payload):
        d = s.recv(65536)
        if not d: break
        got += d
    dt = max(.1, time.time() - t0)
    print(label, 'socks echo', len(got), got == payload, 'dt', round(dt, 1),
          'KB/s', round(len(payload) / dt / 1024, 1))
    st = cl.status()
    print(label, 'status', {k: st[k] for k in
          ('state', 'resolver', 'transport', 'qtype', 'rtt_ms', 'mtu',
           'queries', 'errors', 'unacked', 'degraded')}, 'peer', st['peer'])
    s.close(); cl.stop(); time.sleep(1)
print('scan', scan_resolvers(domain, timeout=3)[:6])
print('LIVE OK')
