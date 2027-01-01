"""TIREXNET DNS client v3: scored multipath, parallel poll workers,
UDP -> TCP/53 -> DoH/DoT fallback, adaptive MTU/timeouts, backpressure,
keepalive, session-resume grace, negotiated compression (TX2H, falls back
to TX1H on old servers), user-selected query-type subset honoured in the
handshake too, and a truthful status() snapshot.
Wire-compatible with v1/v2 servers and configs (new fields optional).
"""
import base64, json, os, random, socket, ssl, struct, threading, time, zlib
import urllib.request
from .crypto import keypair, x25519, hkdf, seal, open_
from .engine import *

IR_RESOLVERS = ['217.218.127.127', '217.218.155.155', '185.51.200.2',
                '178.22.122.100', '185.55.226.26', '5.202.100.100',
                '85.15.1.14', '2.188.21.20']
GLOBAL_RESOLVERS = ['8.8.8.8', '1.1.1.1', '9.9.9.9', '8.8.4.4', '1.0.0.1']
QCAP = {16: 880, 10: 880, 64: 290, 65: 290, 28: 225, 5: 88, 15: 88, 33: 88, 1: 120}


class Resolver:
    """Live scoring: EWMA RTT + jitter, success quality, per-transport
    quality, exponential cooldown after failures."""
    def __init__(self, addr):
        a = str(addr).strip()
        if a.startswith('[') and ']' in a:
            self.host = a[1:a.index(']')]
            rest = a[a.index(']') + 1:]
            self.port = int(rest[1:]) if rest.startswith(':') and rest[1:].isdigit() else 53
        elif a.count(':') == 1:
            self.host, p = a.rsplit(':', 1)
            self.port = int(p) if p.isdigit() else 53
        else:
            self.host, self.port = a, 53
        self.address = a
        self.rtt = 0.30
        self.jitter = 0.05
        self.quality = 0.70
        self.fails = 0
        self.ok = 0
        self.cooldown_until = 0.0
        self.transport_quality = {'udp': 0.7, 'tcp': 0.7, 'doh': 0.7}
        self.last_error = ''

    @property
    def score(self):
        s = self.quality / (0.05 + self.rtt + self.jitter)
        if time.time() < self.cooldown_until:
            s *= 0.05
        return s

    def _good(self, transport, dt):
        self.jitter = 0.8 * self.jitter + 0.2 * abs(dt - self.rtt)
        self.rtt = 0.8 * self.rtt + 0.2 * dt
        self.quality += 0.12 * (1 - self.quality)
        q = self.transport_quality.get(transport, 0.7)
        self.transport_quality[transport] = q + 0.15 * (1 - q)
        self.fails = 0
        self.ok += 1
        self.cooldown_until = 0.0

    def _bad(self, transport, err):
        self.quality *= 0.62
        q = self.transport_quality.get(transport, 0.7)
        self.transport_quality[transport] = q * 0.55
        self.fails += 1
        self.last_error = str(err)[:120]
        self.cooldown_until = time.time() + min(30.0, 0.5 * (2 ** min(self.fails, 6)))

    def query(self, msg, timeout=2.5, tcp=False):
        t = time.time()
        try:
            if tcp:
                with socket.create_connection((self.host, self.port), timeout=timeout) as s:
                    s.settimeout(timeout)
                    s.sendall(struct.pack('!H', len(msg)) + msg)
                    hdr = b''
                    while len(hdr) < 2:
                        chunk = s.recv(2 - len(hdr))
                        if not chunk:
                            raise ConnectionError('tcp dns eof')
                        hdr += chunk
                    ln = struct.unpack('!H', hdr)[0]
                    data = b''
                    while len(data) < ln:
                        chunk = s.recv(ln - len(data))
                        if not chunk:
                            raise ConnectionError('tcp dns eof')
                        data += chunk
            else:
                fam = socket.AF_INET6 if ':' in self.host else socket.AF_INET
                s = socket.socket(fam, socket.SOCK_DGRAM)
                try:
                    s.sendto(msg, (self.host, self.port))
                    deadline = t + timeout
                    data = None
                    while time.time() < deadline:
                        s.settimeout(max(0.05, deadline - time.time()))
                        chunk, addr = s.recvfrom(8192)
                        if chunk[:2] == msg[:2]:
                            data = chunk
                            break
                    if data is None:
                        raise TimeoutError('dns udp timeout')
                finally:
                    s.close()
        except Exception as e:
            self._bad('tcp' if tcp else 'udp', e)
            raise
        self._good('tcp' if tcp else 'udp', time.time() - t)
        return data


class DohEndpoint:
    """DNS-over-HTTPS fallback (RFC 8484). After UDP/TCP 53 fail, or when
    dns_tcp=doh. Helps when port 53 is hijacked but HTTPS passes; useless
    if HTTPS is also walled (honest limit)."""
    def __init__(self, url):
        self.url = url
        self.address = url
        self.rtt = 0.4
        self.jitter = 0.05
        self.quality = 0.6
        self.fails = 0
        self.ok = 0
        self.cooldown_until = 0.0
        self.transport_quality = {'doh': 0.6}
        self.last_error = ''

    @property
    def score(self):
        s = self.quality / (0.05 + self.rtt + self.jitter)
        if time.time() < self.cooldown_until:
            s *= 0.05
        return s

    def query(self, msg, timeout=4.0, tcp=False):
        t = time.time()
        try:
            req = urllib.request.Request(
                self.url, data=msg, method='POST',
                headers={'Content-Type': 'application/dns-message',
                         'Accept': 'application/dns-message'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(65536)
            if len(data) < 12 or data[:2] != msg[:2]:
                raise ConnectionError('doh bad response')
        except Exception as e:
            self.quality *= 0.62
            self.fails += 1
            self.last_error = str(e)[:120]
            self.cooldown_until = time.time() + min(30.0, 0.5 * (2 ** min(self.fails, 6)))
            raise
        dt = time.time() - t
        self.jitter = 0.8 * self.jitter + 0.2 * abs(dt - self.rtt)
        self.rtt = 0.8 * self.rtt + 0.2 * dt
        self.quality += 0.12 * (1 - self.quality)
        self.fails = 0
        self.ok += 1
        self.cooldown_until = 0.0
        return data


class DotEndpoint:
    """DNS-over-TLS fallback (RFC 7858) to a public resolver:853.
    Helps when plain 53 is hijacked but TLS passes; useless if both are
    walled (honest limit). SNI = hostname part when given."""
    def __init__(self, addr):
        a = str(addr).strip()
        if a.count(':') == 1 and a.rsplit(':', 1)[1].isdigit():
            self.host, self.port = a.rsplit(':', 1); self.port = int(self.port)
        else:
            self.host, self.port = a, 853
        self.address = a; self.rtt = 0.4; self.jitter = 0.05
        self.quality = 0.6; self.fails = 0; self.ok = 0
        self.cooldown_until = 0.0; self.transport_quality = {'dot': 0.6}
        self.last_error = ''
    @property
    def score(self):
        s = self.quality / (0.05 + self.rtt + self.jitter)
        return s * 0.05 if time.time() < self.cooldown_until else s
    def query(self, msg, timeout=4.0, tcp=False):
        t = time.time()
        try:
            ctx = ssl.create_default_context()
            raw = socket.create_connection((self.host, self.port), timeout=timeout)
            with ctx.wrap_socket(raw, server_hostname=self.host) as s:
                s.settimeout(timeout)
                s.sendall(struct.pack('!H', len(msg)) + msg)
                hdr = b''
                while len(hdr) < 2:
                    chunk = s.recv(2 - len(hdr))
                    if not chunk: raise ConnectionError('dot eof')
                    hdr += chunk
                ln = struct.unpack('!H', hdr)[0]; data = b''
                while len(data) < ln:
                    chunk = s.recv(ln - len(data))
                    if not chunk: raise ConnectionError('dot eof')
                    data += chunk
            if len(data) < 12 or data[:2] != msg[:2]:
                raise ConnectionError('dot bad response')
        except Exception as e:
            self.quality *= 0.62; self.fails += 1
            self.last_error = str(e)[:120]
            self.cooldown_until = time.time() + min(30.0, 0.5 * (2 ** min(self.fails, 6)))
            raise
        dt = time.time() - t
        self.jitter = 0.8 * self.jitter + 0.2 * abs(dt - self.rtt)
        self.rtt = 0.8 * self.rtt + 0.2 * dt
        self.quality += 0.12 * (1 - self.quality)
        self.fails = 0; self.ok += 1; self.cooldown_until = 0.0
        return data

class Client:
    def __init__(self, cfg):
        self.cfg = normalize_cfg(dict(cfg))
        self.domain = self.cfg['domain']
        self.token = self.cfg['token']
        self.server_pub = base64.urlsafe_b64decode(self.cfg['pubkey'] + '==')
        resolvers = self.cfg.get('resolvers') or []
        if not resolvers:
            mode = self.cfg.get('resolver_mode', 'mixed')
            resolvers = {'ir': IR_RESOLVERS, 'global': GLOBAL_RESOLVERS}.get(
                mode, IR_RESOLVERS + GLOBAL_RESOLVERS)
        self.resolvers = [Resolver(r) for r in resolvers]
        self.doh = [DohEndpoint(u) for u in self.cfg.get('doh', [])]
        self.dot = [DotEndpoint(u) for u in self.cfg.get('dot', [])]
        self.compression_wanted = bool(self.cfg.get('compression', True))
        self.compression = False  # only after TX2H negotiation
        self.indexed = False  # v3 indexed multi-record downstream
        self.case_randomize = bool(self.cfg.get('case_randomize', False))
        self.qtypes = [QTYPES[q] for q in self.cfg['query_types']]
        self.qquality = {q: 0.7 for q in self.qtypes}
        self.tcp_mode = self.cfg.get('dns_tcp', 'auto')
        self.parallel = self.cfg['parallel']
        self.fec_n = self.cfg['fec']
        self.keepalive = self.cfg['keepalive_ms'] / 1000.0
        by_qname = max(50, (240 - len(self.domain) - 1) * 5 // 8 - 2)
        self.qname_cap = by_qname
        # A wire must fit the downstream capacity of the biggest selected
        # query type, or it can never be delivered (A-only/CNAME-only
        # subsets deadlocked before: wire 104B > A cap 60B).
        self.wire_cap = max(QCAP.get(q, 200) for q in self.qtypes) - 2  # +2B length prefix downstream
        self.mtu_max = min(self.cfg['mtu_max'], by_qname, self.wire_cap)
        self.mtu_min = min(self.cfg['mtu_min'], self.mtu_max)
        self.mtu = max(self.mtu_min, min(self.cfg['mtu'], self.mtu_max))
        self._mtu_streak = 0
        self.peer = None
        self.sid = None
        self.info = {}
        self.streams = {}
        self.next_stream = 1
        self.out = []
        self.out_bytes = 0
        self.out_cap = self.cfg.get('queue_kb', 512) * 1024
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.alive = False
        self.stopping = False
        self.qi = 0
        self.generation = 0
        self._reconnecting = False
        self._workers = []
        self.stats = {'up': 0, 'down': 0, 'queries': 0, 'errors': 0,
                      'reconnects': 0, 'started': time.time()}
        self.state = 'idle'
        self.last_error = ''
        self.last_resolver = ''
        self.last_transport = ''
        self.last_qtype = ''
        self.last_rtt_ms = 0
        self.last_activity = 0.0
        self._bps_up = 0.0
        self._bps_down = 0.0
        self._bps_t = time.time()
        self._bps_up0 = 0
        self._bps_down0 = 0
        self._poll_lock = threading.Lock()
        self._last_empty_poll = 0.0
        self._deliver_lock = threading.Lock()
        self._zbuf = ZBuffer()

    def _pick_qtype(self, forced=None):
        if forced:
            return forced
        self.qi += 1
        # Downstream capacity matters most: TXT/HTTPS/AAAA carry real data.
        # Small qtypes (A/CNAME/MX/SRV) are probed occasionally so a filtered
        # big qtype is noticed, but they must not throttle the tunnel.
        big = [q for q in self.qtypes if QCAP.get(q, 0) >= 240]
        pool = self.qtypes if (self.qi % 16 == 0 or not big) else big
        healthy = [q for q in pool if self.qquality.get(q, 0.7) > 0.35]
        pool = healthy or pool
        # TXT carries ~4 downstream wires; weight it heavily when healthy
        weighted = pool + [16] * 3 if 16 in pool else pool
        return weighted[self.qi % len(weighted)]

    def _attempts(self, max_resolvers=4):
        now = time.time()
        def ranked(transport):
            rs = sorted(self.resolvers,
                        key=lambda r: -r.score * r.transport_quality.get(transport, 0.7))
            live = [r for r in rs if now >= r.cooldown_until]
            return (live or rs)[:max_resolvers]
        mode = str(self.tcp_mode).lower()
        udp = [(r, 'udp') for r in ranked('udp')]
        tcp = [(r, 'tcp') for r in ranked('tcp')]
        doh = [(d, 'doh') for d in sorted(self.doh, key=lambda d: -d.score)[:2]]
        dot = [(d, 'dot') for d in sorted(self.dot, key=lambda d: -d.score)[:2]]
        if mode == 'udp': plan = udp
        elif mode == 'tcp': plan = tcp
        elif mode == 'doh': plan = doh + dot
        elif mode == 'dot': plan = dot + doh
        else:  # auto: UDP first unless it looks dead, then TCP/53, DoH, DoT
            udp_dead = udp and all(
                r.transport_quality.get('udp', 0.7) < 0.25 for r, _ in udp)
            plan = (tcp[:3] + udp[:2] if udp_dead else udp[:3] + tcp[:2]) + doh + dot
        return plan or udp

    def _exchange(self, wire, qtype=None, max_resolvers=4, retry_same=False,
                  accept=None):
        qtype = self._pick_qtype(qtype)
        name = labels(wire, self.domain, self.case_randomize)
        if len(name) > 240:
            raise ValueError('qname too long, lower mtu')
        txid, msg = dns_query(name, qtype)
        last = None
        for endpoint, transport in self._attempts(max_resolvers):
            if self.stopping:
                raise ConnectionError('client stopping')
            t = time.time()
            try:
                if transport in ('doh', 'dot'):
                    timeout = max(1.5, min(5.0, endpoint.rtt * 4 + 1.0))
                else:
                    timeout = max(0.7, min(2.5, endpoint.rtt * 4 + 0.5))
                resp = endpoint.query(msg, timeout=timeout,
                                      tcp=(transport == 'tcp'))
            except Exception as e:
                last = e
                continue
            if len(resp) < 2 or struct.unpack('!H', resp[:2])[0] != txid:
                last = ConnectionError('txid mismatch via ' + endpoint.address)
                continue
            down = decode_answers(resp, self.domain, indexed=self.indexed)
            if accept is not None and not accept(down):
                alt = decode_answers(resp, self.domain, indexed=not self.indexed)
                if accept(alt):
                    down = alt
            if down and (accept is None or accept(down)):
                self.stats['queries'] += 1
                self.last_resolver = endpoint.address
                self.last_transport = transport
                self.last_qtype = RTYPES.get(qtype, str(qtype))
                self.last_rtt_ms = int((time.time() - t) * 1000)
                self.last_activity = time.time()
                q = self.qquality.get(qtype, 0.7)
                self.qquality[qtype] = q + 0.12 * (1 - q)
                self._mtu_good(len(wire))
                return down
            self.qquality[qtype] = self.qquality.get(qtype, 0.7) * 0.6
            try:
                tc = bool(struct.unpack('!H', resp[2:4])[0] & 0x0200)
            except Exception:
                tc = False
            if tc and transport == 'udp':
                continue
            last = ConnectionError(
                'empty downstream via %s qtype=%s' % (endpoint.address, qtype))
            if retry_same:
                continue
            self._mtu_bad()  # resolver answered but downstream empty: MTU/qtype issue
            raise last
        # All paths timed out/refused: network/resolver failure, not proof
        # the MTU is too big. Shrinking MTU here only slows recovery.
        raise ConnectionError('all resolvers failed: %s' % last)

    def _mtu_good(self, wire_len):
        if self.cfg.get('mtu_mode') == 'fixed':
            return
        if wire_len >= self.mtu - 8 and self.mtu < self.mtu_max:
            self._mtu_streak += 1
            if self._mtu_streak >= 4:
                self.mtu = min(self.mtu_max, self.mtu + 15)
                self._mtu_streak = 0
        else:
            self._mtu_streak = 0

    def _mtu_bad(self):
        if self.cfg.get('mtu_mode') == 'fixed':
            return
        self._mtu_streak = 0
        if self.mtu > self.mtu_min:
            self.mtu = max(self.mtu_min, int(self.mtu * 0.8))

    @property
    def data_chunk(self):
        return max(16, self.mtu - 41)

    def connect(self):
        self.stopping = False
        self.state = 'connecting'
        try:
            info = self._handshake()
        except Exception as e:
            self.state = 'error'
            self.last_error = str(e)[:200]
            raise
        self.alive = True
        self.state = 'connected'
        self._start_workers()
        return info

    def _handshake(self):
        # Honour the user-selected query-type subset (panel/app chips),
        # biggest downstream capacity first, TXT repeated as anchor.
        names = sorted(self.cfg['query_types'],
                       key=lambda q: -QCAP.get(QTYPES[q], 0))
        order = []
        for q in names + (['TXT'] if 'TXT' in names else []) + names:
            if len(order) < 10:
                order.append(q)
        down = None; last = None
        # One ephemeral key for the whole handshake: retries are then
        # idempotent on the server (same session, no orphans).
        priv, pub = keypair()
        # TX2H negotiates v3 features (compression). Old servers answer
        # TX1Eunknown-session -> fall back to plain TX1H, same config.
        for magic in (b'TX2H', b'TX1H'):
            for qt_name in order:
                shared = x25519(priv, self.server_pub)
                if shared == b'\0' * 32:
                    raise ConnectionError('bad server pubkey')
                key = hkdf(shared, info=b'hello')[:32]
                plain = self.token.encode()
                if magic == b'TX2H':
                    # short keys: hello must fit one QNAME (~140B budget)
                    feats = {'v': 3, 'c': 1 if self.compression_wanted else 0,
                             'q': ''.join(QCODE[q] for q in self.cfg['query_types'])}
                    plain += b'\n' + json.dumps(feats).encode()
                wire = magic + pub + seal(key, b'\0' * 12, plain,
                                          b'tirexnet-hello')
                try:
                    down = self._exchange(
                        wire, QTYPES[qt_name],
                        max_resolvers=len(self.resolvers), retry_same=True,
                        accept=lambda d: d.startswith(b'TX1A') or d.startswith(b'TX1E'))
                except Exception as e:
                    last = e; continue
                if down.startswith(b'TX1E'):
                    text = down.decode(errors='replace')
                    if magic == b'TX2H' and 'unknown-session' in text:
                        last = ConnectionError(text); down = None; break
                    raise ConnectionError(text)
                try:
                    epub = down[4:36]
                    # A/AAAA answers pad the last record with zeros; AEAD
                    # verification tells us exactly where the real bytes end.
                    info = None
                    for trim in range(0, 16):
                        blob = down[36:len(down) - trim if trim else len(down)]
                        try:
                            info = json.loads(open_(
                                key, b'\1' + b'\0' * 11, blob, b'tirexnet-hello'))
                            break
                        except Exception:
                            continue
                    if info is None:
                        raise ConnectionError('hello auth failed')
                    break
                except Exception as e:
                    last = e; down = None; continue
            if down and down.startswith(b'TX1A'):
                break
        if not down or not down.startswith(b'TX1A'):
            raise ConnectionError('handshake failed: %s' % last)
        with self.lock:
            self.sid = bytes.fromhex(info['sid'])
            self.info = info
            self.compression = bool(
                self.compression_wanted and
                'compression' in (info.get('features') or []))
            self.indexed = info.get('v', 2) >= 3
            keys = hkdf(x25519(priv, epub),
                        info=b'session-' + self.token.encode()[:8], n=64)
            self.peer = Peer(keys[:32], keys[32:], dir_send=0, fec_n=self.fec_n)
            self.out = []; self.out_bytes = 0
            self.generation += 1
            self.last_activity = time.time()
            self.cond.notify_all()
        return info

    def _start_workers(self):
        self._workers = [w for w in self._workers if w.is_alive()]
        while len(self._workers) < self.parallel:
            w = threading.Thread(target=self._pump, daemon=True,
                                 name='tirexnet-dns-pump-%d' % len(self._workers))
            w.start()
            self._workers.append(w)

    def stop(self):
        self.stopping = True
        self.alive = False
        self.state = 'stopped'
        with self.cond:
            self.cond.notify_all()
        for s in list(self.streams.values()):
            try:
                s.close()
            except Exception:
                pass
        self.streams.clear()

    def _reconnect(self, generation):
        with self.lock:
            if self._reconnecting or generation != self.generation or self.stopping:
                return
            self._reconnecting = True
        self.state = 'reconnecting'
        for s in list(self.streams.values()):
            try:
                s.close()
            except Exception:
                pass
        self.streams.clear()
        delay = 0.2
        try:
            while not self.stopping:
                try:
                    self._handshake()
                    self.stats['reconnects'] += 1
                    self.state = 'connected'
                    return
                except Exception as e:
                    self.last_error = str(e)[:200]
                    time.sleep(delay + random.uniform(0, delay))
                    delay = min(8.0, delay * 2)
        finally:
            with self.lock:
                self._reconnecting = False

    def send_frame(self, ftype, stream, payload=b''):
        cap = self.data_chunk  # capture once: adaptive MTU must not
        # change slice bounds mid-split (overlap/gap corruption)
        if ftype == T_DATA and self.compression:
            parts = z_chunks(payload, cap)
            if parts:
                for part in parts:
                    self.send_frame(T_DATA_Z, stream, part)
                return
        if ftype == T_DATA and len(payload) > cap:
            for i in range(0, len(payload), cap):
                self.send_frame(ftype, stream, payload[i:i + cap])
            return
        deadline = time.time() + 60
        with self.cond:
            while (((self.out_bytes > self.out_cap) or
                    (self.peer is not None and self.peer.unacked_count() > 64))
                   and self.alive and not self.stopping and ftype == T_DATA):
                if time.time() > deadline:
                    raise ConnectionError('send queue full (backpressure timeout)')
                self.cond.wait(timeout=0.5)
            if not self.peer:
                raise ConnectionError('not connected')
            wire = self.peer.make(ftype, stream, payload)
            self.out.append(wire)
            self.out_bytes += len(wire)
            for parity in self.peer.drain_parity():
                self.out.append(parity)
                self.out_bytes += len(parity)

    def _pump(self):
        idle_streak = 0
        down_full = False
        while self.alive and not self.stopping:
            with self.lock:
                peer, sid, generation = self.peer, self.sid, self.generation
                reconnecting = self._reconnecting
            if peer is None or sid is None or reconnecting:
                time.sleep(0.05)
                continue
            with self.cond:
                queued, self.out = self.out, []
                self.out_bytes = 0
                self.cond.notify_all()
            wires, seen = [], set()
            for w in queued + peer.retransmits():
                if w not in seen:
                    seen.add(w)
                    wires.append(w)
            payload = bytearray(sid)
            rest, packed = [], []
            for w in wires:
                if len(payload) == 4 and 4 + 2 + len(w) > self.qname_cap:
                    if w[:1] == b'\xf0':
                        continue  # parity too big for one qname: drop it,
                        # ARQ still guarantees delivery (never deadlock)
                    rest.append(w)
                    continue
                if (len(payload) + 2 + len(w) <= self.mtu
                        or len(payload) == 4):
                    payload += struct.pack('!H', len(w)) + w
                    packed.append(w)
                elif w in queued:
                    rest.append(w)
            if rest:
                with self.cond:
                    self.out = rest + self.out
                    self.out_bytes += sum(len(w) for w in rest)
            if len(payload) == 4:
                idle_streak += 1
                # Pace empty polls: downstream only arrives on a poll, but
                # an unpaced poll storm overloads resolvers and the server
                # and collapses throughput. One paced empty poll at a time
                # across workers; full downstream answers repoll at once.
                if self.streams or peer.unacked_count() > 0:
                    interval = 0.0 if down_full else max(
                        0.01, min(0.05, (self.last_rtt_ms or 100) / 2000.0))
                else:
                    interval = min(self.keepalive,
                                   0.1 * (2 ** min(idle_streak, 6)))
                with self._poll_lock:
                    wait = self._last_empty_poll + interval - time.time()
                    if wait <= 0:
                        self._last_empty_poll = time.time()
                if wait > 0:
                    with self.cond:
                        self.out = queued + self.out
                        self.out_bytes += sum(len(w) for w in queued)
                    time.sleep(min(wait, 0.25))
                    continue
            else:
                idle_streak = 0
            ack_wire = peer.ack_only()
            if len(payload) + 2 + len(ack_wire) <= self.mtu:
                payload += struct.pack('!H', len(ack_wire)) + ack_wire
            if len(payload) + 6 <= self.mtu:
                payload += b'\xff\xff' + os.urandom(4)
            try:
                down = self._exchange(bytes(payload))
            except Exception as e:
                self.stats['errors'] += 1
                self.last_error = str(e)[:200]
                with self.cond:
                    back = [w for w in packed if w in queued]
                    self.out = back + self.out
                    self.out_bytes += sum(len(w) for w in back)
                time.sleep(0.15 + random.uniform(0, 0.15))
                continue
            self.stats['up'] += len(payload)
            self.stats['down'] += len(down)
            if down.startswith(b'TX1E'):
                text = down.decode(errors='replace')
                self.last_error = text
                if 'unknown-session' in text:
                    self._reconnect(generation)
                else:
                    time.sleep(0.4)
                continue
            if down.startswith(b'TX1.'):
                continue
            delivered_any = False
            off = 0
            while off + 2 <= len(down):
                ln = struct.unpack('!H', down[off:off + 2])[0]
                off += 2
                if off + ln > len(down):
                    break
                w = down[off:off + ln]
                off += ln
                if not w:
                    continue
                # serialize receive+dispatch across parallel workers, or
                # two workers can write stream bytes to the local socket
                # out of order even though Peer delivery is ordered
                with self._deliver_lock:
                    try:
                        delivered = peer.receive(w)
                    except Exception:
                        continue
                    for ftype, stream, data in delivered:
                        delivered_any = True
                        self._frame(ftype, stream, data)
            down_full = len(down) > 400
            if delivered_any:
                idle_streak = 0

    def _frame(self, ftype, stream, data):
        if ftype == T_DATA_Z:
            data = self._zbuf.feed(stream, data)
            if data is None:
                return
            ftype = T_DATA
        s = self.streams.get(stream)
        if ftype == T_DATA and s:
            try:
                s.sendall(data)
            except Exception:
                self.streams.pop(stream, None)
                try:
                    s.close()
                except Exception:
                    pass
        elif ftype in (T_CLOSE, T_ERR) and s:
            self.streams.pop(stream, None)
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                s.close()
            except Exception:
                pass

    def open_stream(self, host, port, local_sock):
        with self.lock:
            sid = self.next_stream
            while sid == 0 or sid in self.streams:
                sid = (sid + 1) & 0xFFFF
            self.next_stream = (sid + 1) & 0xFFFF
            self.streams[sid] = local_sock
        try:
            self.send_frame(T_OPEN, sid, ('%s:%d' % (host, port)).encode())
        except Exception:
            self.streams.pop(sid, None)
            raise
        return sid

    def status(self):
        now = time.time()
        dt = now - self._bps_t
        if dt >= 1.0:
            self._bps_up = (self.stats['up'] - self._bps_up0) / dt
            self._bps_down = (self.stats['down'] - self._bps_down0) / dt
            self._bps_t = now
            self._bps_up0 = self.stats['up']
            self._bps_down0 = self.stats['down']
        age = now - self.last_activity if self.last_activity else 9999
        degraded = bool(self.alive and age > max(10.0, self.keepalive * 2))
        return {
            'state': 'degraded' if degraded and self.state == 'connected' else self.state,
            'connected': bool(self.alive and self.peer and not self._reconnecting
                              and not degraded),
            'degraded': degraded, 'last_success_age_s': round(age, 1),
            'compression': self.compression, 'transport_mode': self.tcp_mode,
            'query_types': self.cfg['query_types'],
            'domain': self.domain,
            'resolver': self.last_resolver,
            'transport': self.last_transport,
            'qtype': self.last_qtype,
            'rtt_ms': self.last_rtt_ms,
            'mtu': self.mtu, 'mtu_min': self.mtu_min, 'mtu_max': self.mtu_max,
            'parallel': self.parallel, 'fec': self.fec_n,
            'up_bytes': self.stats['up'], 'down_bytes': self.stats['down'],
            'up_bps': round(self._bps_up), 'down_bps': round(self._bps_down),
            'queries': self.stats['queries'], 'errors': self.stats['errors'],
            'reconnects': self.stats['reconnects'],
            'streams': len(self.streams), 'queued_bytes': self.out_bytes,
            'unacked': self.peer.unacked_count() if self.peer else 0,
            'rto_ms': int(self.peer.rto * 1000) if self.peer else 0,
            'last_error': self.last_error,
            'peer': dict(self.peer.stats) if self.peer else {},
            'resolvers': [{'address': r.address, 'rtt_ms': int(r.rtt * 1000),
                           'quality': round(r.quality, 2), 'fails': r.fails,
                           'ok': r.ok} for r in
                          sorted(self.resolvers, key=lambda r: -r.score)[:5]],
        }

    def socks5(self, host='127.0.0.1', port=1080):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(128)
        print('TIREXNET DNS SOCKS5 %s:%d' % (host, port))
        while not self.stopping:
            c, _ = srv.accept()
            threading.Thread(target=self._socks_conn, args=(c,),
                             daemon=True).start()

    @staticmethod
    def _read_exact(c, n):
        data = b''
        while len(data) < n:
            chunk = c.recv(n - len(data))
            if not chunk:
                raise ConnectionError('socks eof')
            data += chunk
        return data

    def _socks_conn(self, c):
        stream_id = 0
        handed_off = False
        try:
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            greeting = self._read_exact(c, 2)
            if greeting[0] != 5:
                return
            methods = self._read_exact(c, greeting[1])
            if 0 not in methods:
                c.sendall(b'\x05\xff')
                return
            c.sendall(b'\x05\x00')
            req = self._read_exact(c, 4)
            if req[1] != 1:
                c.sendall(b'\x05\x07\x00\x01\0\0\0\0\0\0')
                return
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._read_exact(c, 4))
            elif atyp == 3:
                host = self._read_exact(c, self._read_exact(c, 1)[0]).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._read_exact(c, 16))
            else:
                c.sendall(b'\x05\x08\x00\x01\0\0\0\0\0\0')
                return
            port = struct.unpack('!H', self._read_exact(c, 2))[0]
            stream_id = self.open_stream(host, port, c)
            c.sendall(b'\x05\x00\x00\x01\0\0\0\0\0\0')
            while True:
                data = c.recv(8192)
                if not data:
                    break
                self.send_frame(T_DATA, stream_id, data)
            try:
                self.send_frame(T_CLOSE, stream_id)
            except Exception:
                pass
            try:
                c.shutdown(socket.SHUT_WR)
            except Exception:
                pass
            handed_off = stream_id in self.streams
            if handed_off:
                def watchdog(sid=stream_id, sock=c):
                    time.sleep(30)
                    if self.streams.pop(sid, None) is sock:
                        try:
                            sock.close()
                        except Exception:
                            pass
                threading.Thread(target=watchdog, daemon=True).start()
        except Exception:
            if stream_id:
                try:
                    self.send_frame(T_CLOSE, stream_id)
                except Exception:
                    pass
                self.streams.pop(stream_id, None)
        finally:
            if not handed_off:
                try:
                    c.close()
                except Exception:
                    pass


def scan_resolvers(domain, resolvers=None, timeout=2.0, include_doh=True,
                   qtypes=None, transports=('udp', 'tcp')):
    """Parallel probe: [(resolver, ok, rtt, note)] best first.

    Anti-hijack: the probe label is random per scan and a resolver only
    counts as ok when the authoritative server's own marker comes back
    (TX1Eunknown-session for a garbage session id, or a tunnel answer).
    A hijacking resolver inventing answers fails this check. Each
    resolver is tried on UDP then TCP/53 (when enabled) and with the
    first selected query type that answers."""
    targets = [Resolver(a) for a in (resolvers or IR_RESOLVERS + GLOBAL_RESOLVERS)]
    if include_doh:
        targets += [DohEndpoint(u) for u in DEFAULT_DOH]
        targets += [DotEndpoint(u) for u in DEFAULT_DOT]
    qnames = [q for q in (qtypes or ['TXT']) if q in QTYPES] or ['TXT']
    nonce = os.urandom(6).hex()
    out = []; lock = threading.Lock()

    def probe(endpoint):
        t = time.time(); note = 'no-answer'; ok = False
        is_resolver = isinstance(endpoint, Resolver)
        tries = []
        for qn in qnames[:3]:
            if is_resolver and 'udp' in transports:
                tries.append((qn, False))
            if is_resolver and 'tcp' in transports:
                tries.append((qn, True))
            if not is_resolver:
                tries.append((qn, False))
        for qn, tcp in tries:
            try:
                txid, msg = dns_query(
                    labels(b'\xde\xad' + nonce.encode(), domain), QTYPES[qn])
                resp = endpoint.query(msg, timeout=timeout, tcp=tcp)
                down = decode_answers(resp, domain)
                if down.startswith(b'TX1E') or down.startswith(b'TX1A') or len(down) > 20:
                    ok = True
                    note = 'ok %s/%s' % (qn, 'tcp' if tcp else
                                         ('doh' if isinstance(endpoint, DohEndpoint)
                                          else 'dot' if isinstance(endpoint, DotEndpoint)
                                          else 'udp'))
                    break
                note = 'hijack-or-empty %s' % qn
            except Exception as e:
                note = str(e)[:60]
        with lock:
            out.append((endpoint.address, ok, round(time.time() - t, 3), note))

    threads = [threading.Thread(target=probe, args=(e,), daemon=True)
               for e in targets]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout * 6 + 2)
    return sorted(out, key=lambda x: (not x[1], x[2]))
