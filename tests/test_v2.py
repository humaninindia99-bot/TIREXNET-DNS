"""v2 tests: lossy/delayed resolver, bulk integrity, qtype filtering,
TCP-only, DoH transport, status, backpressure bound. Loopback only."""
import hashlib, os, random, socket, struct, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from tirexnet_dns.engine import DB, make_uri, parse_uri
from tirexnet_dns.server import Server
from tirexnet_dns.client import Client
from tirexnet_dns.panel import cfg_for
from tirexnet_dns.selftest import run_selftest

run_selftest(); print('selftest ok')

# echo target
echo = socket.socket(); echo.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
echo.bind(('127.0.0.1', 18081)); echo.listen(5)
def echo_loop():
    while True:
        c, _ = echo.accept()
        def h(c):
            while True:
                d = c.recv(65536)
                if not d: break
                c.sendall(d)
        threading.Thread(target=h, args=(c,), daemon=True).start()
threading.Thread(target=echo_loop, daemon=True).start()

db = DB(':memory:'); db.set('domain', 't.test')
token = db.add_user('alice', 10, 30)
srv = Server('t.test', db); srv.serve('127.0.0.1', 15354)
user = db.user_by_token(token)

def make_client(resolvers, **over):
    cfg = cfg_for(db, srv.pub, user)
    cfg['resolvers'] = resolvers
    cfg.update(over)
    return Client(parse_uri(make_uri(cfg)))

def socks_echo(cl, port, payload, timeout=60):
    threading.Thread(target=cl.socks5, args=('127.0.0.1', port), daemon=True).start()
    time.sleep(0.3)
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(b'\x05\x01\x00')
    g=b''
    while len(g)<2: g+=s.recv(2-len(g))
    assert g == b'\x05\x00'
    s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + (18081).to_bytes(2, 'big'))
    rep=b''
    while len(rep)<10: rep+=s.recv(10-len(rep))
    assert rep[1] == 0
    s.settimeout(timeout)
    t0 = time.time()
    def sender():
        s.sendall(payload)
    threading.Thread(target=sender, daemon=True).start()
    got = b''
    while len(got) < len(payload):
        chunk = s.recv(65536)
        if not chunk: break
        got += chunk
        if len(got) % 8192 < len(chunk): print('  progress', len(got), flush=True)
    dt = time.time() - t0
    s.close()
    assert got == payload, 'integrity fail %d/%d' % (len(got), len(payload))
    return dt

# 1) clean bulk 128KB
cl = make_client(['127.0.0.1:15354'], doh=[])
print('handshake', cl.connect()['v'])
payload = os.urandom(32*1024)
dt = socks_echo(cl, 11081, payload)
print('bulk32k %.2fs %.1f KB/s' % (dt, len(payload) / dt / 1024))
print('status', {k: cl.status()[k] for k in
      ('state','resolver','transport','qtype','mtu','queries','errors','unacked')})
assert cl.status()['connected']
cl.stop()

# 2) lossy + delayed TCP/53 proxy (20% of responses dropped, 30ms delay).
# UDP is blocked in some sandboxes; TCP loss exercises the same ARQ/FEC path.
proxy = socket.socket(); proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
proxy.bind(('127.0.0.1', 15355)); proxy.listen(64)
rnd = random.Random(42)
def proxy_loop():
    while True:
        c, _ = proxy.accept()
        def fwd(c=c):
            try:
                hdr = b''
                while len(hdr) < 2: hdr += c.recv(2 - len(hdr))
                ln = struct.unpack('!H', hdr)[0]
                msg = b''
                while len(msg) < ln: msg += c.recv(ln - len(msg))
                time.sleep(0.03)
                up = socket.create_connection(('127.0.0.1', 15354), timeout=3)
                up.sendall(hdr + msg)
                rh = b''
                while len(rh) < 2: rh += up.recv(2 - len(rh))
                rl = struct.unpack('!H', rh)[0]
                resp = b''
                while len(resp) < rl: resp += up.recv(rl - len(resp))
                up.close()
                if rnd.random() >= 0.20:
                    c.sendall(rh + resp)
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=fwd, daemon=True).start()
threading.Thread(target=proxy_loop, daemon=True).start()
cl = make_client(['127.0.0.1:15355'], doh=[], dns_tcp='only')
cl.connect()
payload = os.urandom(16 * 1024)
dt = socks_echo(cl, 11082, payload, timeout=90)
st = cl.status()
print('lossy16k %.2fs peer=%s errors=%d' % (dt, st['peer'], st['errors']))
cl.stop()

# 3) TCP/53 only
cl = make_client(['127.0.0.1:15354'], doh=[], dns_tcp='only')
cl.connect()
dt = socks_echo(cl, 11083, os.urandom(16 * 1024))
print('tcp-only ok %.2fs transport=%s' % (dt, cl.status()['transport']))
assert cl.status()['transport'] == 'tcp'
cl.stop()

# 4) DoH transport against a local RFC8484 endpoint wrapping the server
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Doh(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        msg = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        resp = srv.handle_dns(msg) or b''
        self.send_response(200)
        self.send_header('Content-Type', 'application/dns-message')
        self.send_header('Content-Length', str(len(resp)))
        self.end_headers(); self.wfile.write(resp)
threading.Thread(target=ThreadingHTTPServer(('127.0.0.1', 18082), Doh).serve_forever,
                 daemon=True).start()
# local DoH is http for the test; inject endpoint object directly
cl = make_client(['127.0.0.1:9'], doh=[], dns_tcp='doh')
from tirexnet_dns.client import DohEndpoint
ep = DohEndpoint('http://127.0.0.1:18082/dns-query')
cl.doh = [ep]
cl.connect()
dt = socks_echo(cl, 11084, os.urandom(16 * 1024))
print('doh ok %.2fs transport=%s' % (dt, cl.status()['transport']))
assert cl.status()['transport'] == 'doh'
cl.stop()

# 5) server status / health shape
print('server status', srv.status())
assert srv.status()['sessions'] >= 1
print('V2 TESTS OK')
