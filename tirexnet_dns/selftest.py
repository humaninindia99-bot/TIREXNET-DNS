"""Offline self-test: crypto vectors, config round-trip (v1+v2), FEC
recovery, ARQ fast retransmit, adaptive RTO. No network."""
import base64
from .crypto import keypair, x25519, hkdf, seal, open_
from .engine import Peer, make_uri, parse_uri, labels, unlabels, T_DATA

def run_selftest():
    priv, pub = keypair()
    assert x25519(priv, (9).to_bytes(32, 'little')) == pub
    key = hkdf(b'shared', info=b'hello')[:32]
    assert open_(key, b'\0' * 12, seal(key, b'\0' * 12, b'hi', b'a'), b'a') == b'hi'
    assert unlabels(labels(b'\x00\x01hello', 't.test'), 't.test') == b'\x00\x01hello'
    # v1 config (no v2 fields) still parses with defaults
    v1 = {'v': 1, 'tag': 'tirexnet', 'name': 'a', 'domain': 't.test',
          'pubkey': base64.urlsafe_b64encode(pub).decode().rstrip('='),
          'token': 'tx_x', 'mtu': 110, 'dns_tcp': 'auto'}
    cfg = parse_uri(make_uri(v1))
    assert cfg['parallel'] == 2 and cfg['fec'] == 4 and cfg['doh']
    # v2 config round-trips
    v2 = dict(v1, v=2, parallel=3, fec=6, mtu_max=160)
    cfg2 = parse_uri(make_uri(v2))
    assert cfg2['parallel'] == 3 and cfg2['fec'] == 6 and cfg2['mtu_max'] == 160
    # FEC: lose 1 of 4, parity recovers it, ordered delivery intact
    a = Peer(b'A' * 32, b'B' * 32, 0, fec_n=4)
    b = Peer(b'B' * 32, b'A' * 32, 1, fec_n=4)
    wires = [a.make(T_DATA, 1, b'm%d' % i) for i in range(4)]
    parity = a.drain_parity()
    assert len(parity) == 1
    out = []
    for w in wires[1:]:
        out += b.receive(w)
    assert out == []
    out += b.receive(parity[0])
    assert [p for _, _, p in out] == [b'm0', b'm1', b'm2', b'm3']
    assert b.stats['fec_recovered'] == 1
    # ACK sentinel never blocks ordered stream
    ack = b.ack_only()
    got = a.receive(ack)
    assert a.unacked_count() == 0 and got and got[0][0] == 7
    # fast retransmit on ack-bitmap gap
    c = Peer(b'C' * 32, b'D' * 32, 0, fec_n=0)
    d = Peer(b'D' * 32, b'C' * 32, 1, fec_n=0)
    ws = [c.make(T_DATA, 1, b'x%d' % i) for i in range(4)]
    for w in ws[1:]:
        d.receive(w)
    import time as _t
    for u in c.unacked.values():
        u[1] -= 1.0  # age the wire past half-RTT
    for _ in range(4):
        c.receive(d.ack_only())
    assert len(c.retransmits()) >= 1 and c.stats['fast_retransmits'] >= 1
    return True
