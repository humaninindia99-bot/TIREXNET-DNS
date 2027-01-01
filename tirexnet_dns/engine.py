"""TIREXNET DNS engine: original multipath multi-qtype DNS tunnel.
Strengths combined (own implementation, no copied code):
 SlipGate: one-command server, user mgmt, one-tap URI configs
 SlipNet : many transports in one config, resolver scanner/discovery, MTU/padding knobs
 Soar    : multipath over many resolvers at once, UDP+TCP/53 fallback, signed handshake
 Cotten  : speed-first adaptive MTU/window, loss recovery (ARQ bitmap + XOR FEC)
 WhiteDNS: selectable engine profile, SOCKS5 + system-proxy/VPN-ready client core
National-network (NIN) mode: domestic resolver list, direct-authoritative, TCP/53,
 small queries, query-type rotation, jitter/padding, session resume, resolver scoring.
"""
import base64, hashlib, json, os, random, socket, sqlite3, struct, threading, time, urllib.parse, zlib
from .crypto import keypair, x25519, hkdf, seal, open_

QTYPES={'A':1,'CNAME':5,'MX':15,'TXT':16,'AAAA':28,'SRV':33,'SVCB':64,'HTTPS':65,'NULL':10}
RTYPES={v:k for k,v in QTYPES.items()}
T_HELLO,T_HACK,T_OPEN,T_DATA,T_CLOSE,T_PING,T_ACK,T_ERR=range(1,9)
T_DATA_Z=9  # v3: zlib-compressed DATA, only after TX2H feature negotiation
B32='0123456789abcdefghijklmnopqrstuv'
def b32e(data):
 s=''; bits=0; val=0
 for b in data:
  val=(val<<8)|b; bits+=8
  while bits>=5: bits-=5; s+=B32[(val>>bits)&31]
 if bits: s+=B32[(val<<(5-bits))&31]
 return s
def b32d(s):
 out=bytearray(); bits=0; val=0
 for ch in s.lower():
  if ch not in B32: continue
  val=(val<<5)|B32.index(ch); bits+=5
  if bits>=8: bits-=8; out.append((val>>bits)&255)
 return bytes(out)
def labels(data,domain,case_randomize=False):
 enc=b32e(data)
 if case_randomize:
  enc=''.join(c.upper() if (c.isalpha() and random.random()<0.5) else c for c in enc)
 parts=[enc[i:i+50] for i in range(0,len(enc),50)] or ['x']
 return '.'.join(parts+[domain.strip('.')])
def unlabels(name,domain):
 name=name.rstrip('.'); dom=domain.strip('.')
 if name.lower().endswith('.'+dom.lower()): name=name[:-(len(dom)+1)]
 elif name.lower()==dom.lower(): return b''
 return b32d(name.replace('.',''))
# ---- DNS wire ----
def dns_query(name,qtype,edns=1232):
 txid=random.randint(0,65535); q=b''
 for p in name.split('.'): q+=bytes([len(p)])+p.encode()
 q+=b'\0'+struct.pack('!HH',qtype,1)
 hdr=struct.pack('!HHHHHH',txid,0x0100,1,0,0,1 if edns else 0)
 add=b'\0'+struct.pack('!HHIH',41,edns,0,0) if edns else b''
 return txid,hdr+q+add
def _read_name(msg,off):
 labels=[]; jumped=False; end=off; jumps=0
 while True:
  if off>=len(msg): raise ValueError('name out of bounds')
  l=msg[off]
  if l==0: off+=1; break
  if l&0xC0==0xC0:
   if off+2>len(msg): raise ValueError('bad pointer')
   ptr=struct.unpack('!H',msg[off:off+2])[0]&0x3fff
   if ptr>=len(msg): raise ValueError('pointer out of bounds')
   jumps+=1
   if jumps>10: raise ValueError('pointer loop')
   if not jumped: end=off+2
   off=ptr; jumped=True; continue
  if l>63 or off+1+l>len(msg): raise ValueError('bad label')
  labels.append(msg[off+1:off+1+l].decode('ascii','ignore')); off+=1+l
  if sum(len(x)+1 for x in labels)>255: raise ValueError('name too long')
 return '.'.join(labels), (end if jumped else off)
def dns_parse(msg):
 if len(msg)<12: raise ValueError('short dns')
 txid,flags,qd,an,ns,ar=struct.unpack('!HHHHHH',msg[:12]); off=12; qs=[]
 for _ in range(qd):
  name,off=_read_name(msg,off); qt,qc=struct.unpack('!HH',msg[off:off+4]); off+=4; qs.append((name,qt))
 ans=[]
 for _ in range(an+ns+ar):
  if off>=len(msg): break
  name,off=_read_name(msg,off)
  if off+10>len(msg): break
  rt,rc,ttl,rdlen=struct.unpack('!HHIH',msg[off:off+10]); off+=10
  rdata=msg[off:off+rdlen]; ans.append((name,rt,rdata,off)); off+=rdlen
 return txid,flags,qs,ans
def dns_response(query,answers):
 """answers: list[(rtype,rdata_bytes)] for first question."""
 txid,flags,qs,_=dns_parse(query); name,qtype=qs[0]
 q=b''
 for p in name.split('.'): q+=bytes([len(p)])+p.encode()
 q+=b'\0'+struct.pack('!HH',qtype,1)
 hdr=struct.pack('!HHHHHH',txid,0x8500,1,len(answers),0,0); out=hdr+q
 for rt,rdata in answers:
  out+=b'\xc0\x0c'+struct.pack('!HHIH',rt,1,0,len(rdata))+rdata
 return out
QCODE={'TXT':'T','NULL':'N','HTTPS':'H','SVCB':'S','AAAA':'6','CNAME':'C','MX':'M','SRV':'R','A':'A'}
QCODE_R={v:k for k,v in QCODE.items()}
def encode_rdata(qtype,data,domain,indexed=False,idx=0):
 """Encode downstream bytes into rdata of requested type. Returns
 (rtype,rdata,consumed). indexed (v3/TX2H): multi-record types carry a
 1-byte sequence index, because public resolvers may reorder an RRset;
 legacy encoding assumed answer order and broke AAAA via 8.8.8.8."""
 if qtype==16: # TXT, up to ~1000B
  chunk=data[:900]; enc=b32e(chunk).encode(); rd=b''
  for i in range(0,len(enc),200): s=enc[i:i+200]; rd+=bytes([len(s)])+s
  return 16,rd or b'\0',len(chunk)
 if qtype==28:
  if indexed:
   chunk=data[:15]; return 28,bytes([idx])+chunk.ljust(15,b'\0'),len(chunk)
  chunk=data[:16].ljust(16,b'\0'); return 28,chunk,min(16,len(data))
 if qtype==1:
  if indexed:
   chunk=data[:3]; return 1,bytes([idx])+chunk.ljust(3,b'\0'),len(chunk)
  chunk=data[:4].ljust(4,b'\0'); return 1,chunk,min(4,len(data))
 if qtype in (5,15,33): # CNAME/MX/SRV: labels
  cap=89 if indexed else 90; chunk=data[:cap]
  name=labels((bytes([idx])+chunk) if indexed else chunk,'tirexnet.invalid'); rd=b''
  if qtype==15: rd+=struct.pack('!H',10)
  if qtype==33: rd+=struct.pack('!HHH',1,1,53)
  for p in name.split('.'): rd+=bytes([len(p)])+p.encode()
  return qtype,rd+b'\0',len(chunk)
 if qtype in (64,65): # SVCB/HTTPS: priority + target + params carrying data
  chunk=data[:290]; rd=struct.pack('!H',1)+b'\0'+struct.pack('!HH',1,len(chunk))+chunk
  return qtype,rd,len(chunk)
 if qtype==10: # NULL: raw bytes in RDATA (opt-in; many resolvers drop it)
  chunk=data[:880]; return 10,chunk,len(chunk)
 return encode_rdata(16,data,domain)
def decode_answers(msg,domain,indexed=False):
 txid,flags,qs,ans=dns_parse(msg); out=b''; parts=[]
 for name,rt,rdata,off in ans:
  if indexed and rt in (1,28) and rdata:
   parts.append((rdata[0],rdata[1:])); continue
  if indexed and rt in (5,15,33):
   start=off+(2 if rt==15 else 6 if rt==33 else 0)
   nm,_=_read_name(msg,start); raw=unlabels(nm,'tirexnet.invalid')
   if raw: parts.append((raw[0],raw[1:]))
   continue
  if rt==16:
   i=0; s=b''
   while i<len(rdata): l=rdata[i]; s+=rdata[i+1:i+1+l]; i+=1+l
   out+=b32d(s.decode('ascii','ignore'))
  elif rt in (1,28): out+=rdata
  elif rt in (5,15,33):
   start=off+(2 if rt==15 else 6 if rt==33 else 0)
   nm,_=_read_name(msg,start); out+=unlabels(nm,'tirexnet.invalid')
  elif rt in (64,65):
   # priority2 + target root1 + key2 len2 + data
   if len(rdata)>7: out+=rdata[7:]
  elif rt==10: out+=rdata
 if parts:
  return b''.join(p for _i,p in sorted(parts))
 return out
# ---- config URI ----
def make_uri(cfg):
 raw=json.dumps(cfg,separators=(',',':')).encode()
 return 'tirexnet://'+base64.urlsafe_b64encode(raw).decode().rstrip('=')+'#tirexnet'
DEFAULT_DOH=['https://cloudflare-dns.com/dns-query','https://dns.google/dns-query']
DEFAULT_DOT=['dns.google:853','one.one.one.one:853']
DEFAULT_QUERY_TYPES=['TXT','AAAA','HTTPS','CNAME','MX','SRV','A']
def _clamp(v,lo,hi,default):
 try: return max(lo,min(hi,int(v)))
 except Exception: return default
def normalize_cfg(cfg):
 """Fill v2 defaults + validate. Old v1 configs keep working unchanged;
 every new field is optional and old engines ignore unknown fields."""
 if not isinstance(cfg,dict) or cfg.get('tag')!='tirexnet': raise ValueError('bad tag')
 domain=str(cfg.get('domain','')).strip().strip('.').lower()
 if not domain or ' ' in domain or '..' in domain: raise ValueError('bad domain')
 cfg['domain']=domain
 if not cfg.get('token'): raise ValueError('empty token')
 try: pub=base64.urlsafe_b64decode(str(cfg.get('pubkey',''))+'==')
 except Exception: raise ValueError('bad pubkey')
 if len(pub)!=32: raise ValueError('pubkey must be 32 bytes')
 cfg.setdefault('v',1)
 cfg['mtu']=_clamp(cfg.get('mtu',110),50,220,110)
 cfg['mtu_min']=_clamp(cfg.get('mtu_min',70),50,cfg['mtu'],70)
 cfg['mtu_max']=_clamp(cfg.get('mtu_max',180),cfg['mtu'],220,180)
 cfg['parallel']=_clamp(cfg.get('parallel',2),1,4,2)
 cfg['hedge_ms']=_clamp(cfg.get('hedge_ms',350),50,3000,350)
 cfg['fec']=_clamp(cfg.get('fec',4),0,16,4)
 cfg['keepalive_ms']=_clamp(cfg.get('keepalive_ms',15000),2000,120000,15000)
 qts=[str(q).upper() for q in cfg.get('query_types',DEFAULT_QUERY_TYPES) if str(q).upper() in QTYPES]
 cfg['query_types']=list(dict.fromkeys(qts)) or list(DEFAULT_QUERY_TYPES)
 if not isinstance(cfg.get('resolvers'),list): cfg['resolvers']=[]
 cfg['resolvers']=[str(r) for r in cfg['resolvers'] if str(r).strip()]
 doh=cfg.get('doh',DEFAULT_DOH)
 cfg['doh']=[str(u) for u in doh if str(u).startswith('https://')] if isinstance(doh,list) else []
 dot=cfg.get('dot',DEFAULT_DOT)
 cfg['dot']=[str(u) for u in dot if str(u).strip()] if isinstance(dot,list) else []
 # transport: canonical auto|udp|tcp|doh|dot; legacy off=udp-only, only/on kept readable
 tr=str(cfg.get('dns_tcp',cfg.get('transport','auto'))).lower()
 cfg['dns_tcp']={'off':'udp','only':'tcp','on':'auto'}.get(tr,tr if tr in ('auto','udp','tcp','doh','dot') else 'auto')
 cfg['transport']=cfg['dns_tcp']
 cfg.setdefault('mode','nin')
 cfg['mtu_mode']='fixed' if str(cfg.get('mtu_mode','auto')).lower()=='fixed' else 'auto'
 cfg['parallel']=_clamp(cfg.get('parallel',2),1,6,2)
 cfg['compression']=bool(cfg.get('compression',True))
 cfg['case_randomize']=bool(cfg.get('case_randomize',False))
 cfg['discovery']=bool(cfg.get('discovery',False))
 cfg['resolver_mode']=str(cfg.get('resolver_mode','mixed')).lower()
 if cfg['resolver_mode'] not in ('mixed','ir','global','custom'): cfg['resolver_mode']='mixed'
 cfg['resume_grace_ms']=_clamp(cfg.get('resume_grace_ms',20000),0,120000,20000)
 cfg['poll_min_ms']=_clamp(cfg.get('poll_min_ms',10),0,1000,10)
 cfg['queue_kb']=_clamp(cfg.get('queue_kb',512),64,8192,512)
 cfg['max_streams']=_clamp(cfg.get('max_streams',128),1,512,128)
 return cfg
def parse_uri(uri):
 uri=uri.strip()
 if not uri.startswith('tirexnet://'): raise ValueError('not tirexnet config')
 body=uri[len('tirexnet://'):].split('#')[0]
 cfg=json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4)))
 return normalize_cfg(cfg)
# ---- frames ----
def frame(ftype,stream,seq,ack,ackbits,payload=b''):
 return struct.pack('!BHIII',ftype,stream,seq,ack,ackbits)+payload  # never strip bytes: 0x20 in seq/ack is data, not padding
def parse_frame(b):
 ftype,stream,seq,ack,ackbits=struct.unpack('!BHIII',b[:15]); return ftype,stream,seq,ack,ackbits,b[15:]
class Peer:
 """Reliable ordered frame layer over poll/response DNS exchanges.

 v2 (wire-compatible with v1): XOR FEC parity groups (0xF0 wires, ignored by
 v1 peers) that actually recover one lost wire per group, Jacobson/Karels
 adaptive RTO, fast retransmit on ack-bitmap gaps, bounded reorder window,
 duplicate suppression and live stats. Unreliable frames (ACK/PING) use the
 sentinel seq 0xFFFFFFFF and never consume ordered sequence space, so a lost
 ACK can never deadlock the stream."""
 def __init__(self,key_send,key_recv,dir_send,fec_n=4):
  self.ks,self.kr=key_send,key_recv; self.dir=dir_send; self.fec_n=fec_n or 0
  self.seq=0; self.recv_next=0; self.recv_buf={}; self.unacked={}
  self.lock=threading.Lock(); self.counter=0
  self._group=[]; self._parity=[]; self._raw={}
  self.srtt=None; self.rttvar=0.0
  self.stats={'sent':0,'recv':0,'retransmits':0,'fast_retransmits':0,
              'fec_sent':0,'fec_recovered':0,'dup':0,'acked':0}
 def nonce(self,dirb,counter): return bytes([dirb])+counter.to_bytes(8,'little')+b'\0\0\0'
 def ackbits(self):
  bits=0
  for i in range(32):
   if self.recv_next+i in self.recv_buf: bits|=1<<i
  return bits
 @property
 def rto(self):
  if self.srtt is None: return 1.2
  return max(0.35,min(4.0,self.srtt+4*self.rttvar))
 def unacked_count(self):
  with self.lock: return len(self.unacked)
 def make(self,ftype,stream,payload=b'',reliable=True):
  with self.lock:
   if reliable: seq=self.seq; self.seq=(self.seq+1)&0xFFFFFFFF
   else: seq=0xFFFFFFFF
   self.counter+=1; ctr=self.counter
   plain=frame(ftype,stream,seq,self.recv_next,self.ackbits(),payload)
   wire=struct.pack('!I',ctr)+seal(self.ks,self.nonce(self.dir,ctr),plain,b'tirexnet')
   if reliable:
    self.unacked[seq]=[wire,time.time(),0,False,0]; self.stats['sent']+=1
    if self.fec_n:
     self._group.append((seq,wire))
     if len(self._group)>=self.fec_n:
      self._parity.append(self._parity_wire(self._group)); self._group=[]
      self.stats['fec_sent']+=1
   return wire
 def _parity_wire(self,group):
  m=max(len(w) for _,w in group); acc=bytearray(m)
  for _,w in group:
   for i,b in enumerate(w): acc[i]^=b
  return (b'\xf0'+struct.pack('!IB',group[0][0],len(group))+
          b''.join(struct.pack('!H',len(w)) for _,w in group)+bytes(acc))
 def drain_parity(self):
  with self.lock: out,self._parity=self._parity,[]; return out
 def ack_only(self): return self.make(T_ACK,0,b'',reliable=False)
 def ping(self): return self.make(T_PING,0,b'',reliable=False)
 def _ack_locked(self,ack,ackbits):
  now=time.time()
  for s in list(self.unacked):
   if s<ack or (ack<=s<ack+32 and (ackbits>>(s-ack))&1):
    wire,t,retries,fast,dup=self.unacked.pop(s); self.stats['acked']+=1
    if retries==0:  # Karn: only sample never-retransmitted wires
     r=max(0.001,now-t)
     if self.srtt is None: self.srtt,self.rttvar=r,r/2
     else:
      self.rttvar=0.75*self.rttvar+0.25*abs(self.srtt-r)
      self.srtt=0.875*self.srtt+0.125*r
   elif ack<=s<ack+32 and ackbits>>max(0,s-ack+1):
    # later wires acked but this one missing: dup-ack gap -> fast retransmit
    u=self.unacked[s]; u[4]+=1
    # parallel polls reorder upstream wires, so a gap alone is not loss:
    # require several dup-acks AND the wire to be older than half an RTT
    if u[4]>=4 and now-u[1]>max(0.08,(self.srtt or 0.3)/2): u[3]=True
 def receive(self,wire):
  """Delivered (ftype,stream,payload) in order. Parity wires may recover
  exactly one missing wire of their group."""
  if wire[:1]==b'\xf0': return self._receive_parity(wire)
  if len(wire)<4+16+15: raise ValueError('short wire')
  ctr=struct.unpack('!I',wire[:4])[0]
  plain=open_(self.kr,self.nonce(1-self.dir,ctr),wire[4:],b'tirexnet')
  ftype,stream,seq,ack,ackbits,payload=parse_frame(plain)
  with self.lock:
   self._ack_locked(ack,ackbits)
   if seq==0xFFFFFFFF: return [(ftype,stream,payload)]
   self.stats['recv']+=1
   if seq<self.recv_next or seq in self.recv_buf:
    self.stats['dup']+=1; return []
   if seq-self.recv_next>4096: return []  # bounded reorder window
   self.recv_buf[seq]=(ftype,stream,payload); self._raw[seq]=wire
   out=[]
   while self.recv_next in self.recv_buf:
    out.append(self.recv_buf.pop(self.recv_next)); self.recv_next+=1
   for old in [k for k in self._raw if k<self.recv_next-128]: del self._raw[old]
   return out
 def _receive_parity(self,wire):
  try:
   base,count=struct.unpack('!IB',wire[1:6])
   lens=[struct.unpack('!H',wire[6+2*i:8+2*i])[0] for i in range(count)]
   body=wire[6+2*count:]
   if count<2 or count>16 or len(body)<max(lens): return []
  except Exception: return []
  with self.lock:
   missing=[base+i for i in range(count)
            if base+i>=self.recv_next and base+i not in self._raw]
   have=[base+i for i in range(count) if base+i in self._raw]
   if len(missing)!=1 or len(have)!=count-1: return []
   acc=bytearray(body[:max(lens)])
   for s in have:
    w=self._raw[s]
    for i,b in enumerate(w): acc[i]^=b
   recovered=bytes(acc[:lens[missing[0]-base]])
   self.stats['fec_recovered']+=1
  try: return self.receive(recovered)
  except Exception: return []
 def retransmits(self,rto=None,cap=3):
  now=time.time(); base=rto or self.rto; out=[]
  with self.lock:
   for seq in sorted(self.unacked):
    wire,t,retries,fast,dup=self.unacked[seq]
    due=fast or now-t>base*(1.5**min(retries,4))
    if due and len(out)<cap:
     self.unacked[seq]=[wire,now,retries+1,False,0]; out.append(wire)
     self.stats['retransmits']+=1
     if fast: self.stats['fast_retransmits']+=1
  return out
def fec_parity(wires):
 """Legacy helper kept for compatibility; Peer emits grouped parity itself."""
 m=max(len(w) for w in wires); acc=bytearray(m)
 for w in wires:
  for i,b in enumerate(w): acc[i]^=b
 return b'\xf0'+struct.pack('!H',m)+bytes(acc)
# ---- negotiated compression (v3, TX2H only) ----
def z_chunks(payload,cap):
 """Compress whole payload, split into T_DATA_Z payloads (flag byte:
 1=last chunk). Returns None when compression does not pay off."""
 if len(payload)<64: return None
 comp=zlib.compress(payload,1)
 if len(comp)>=len(payload)*0.92: return None
 step=max(16,cap-1); parts=[comp[i:i+step] for i in range(0,len(comp),step)]
 return [bytes([1 if i==len(parts)-1 else 0])+part for i,part in enumerate(parts)]
class ZBuffer:
 """Reassemble T_DATA_Z chunks per stream (ordered delivery guarantees
 sequence). Bounded: a stream buffering >1MB compressed is dropped."""
 def __init__(self): self.buf={}
 def feed(self,stream,payload):
  if not payload: return None
  last=payload[0]&1; cur=self.buf.setdefault(stream,bytearray()); cur+=payload[1:]
  if len(cur)>1048576: self.buf.pop(stream,None); return None
  if not last: return None
  self.buf.pop(stream,None)
  try:
   d=zlib.decompressobj(); out=d.decompress(bytes(cur),1048576)
   return out if not d.unconsumed_tail else None
  except Exception: return None
 def drop(self,stream): self.buf.pop(stream,None)
# ---- user DB ----
class DB:
 def __init__(self,path):
  self.path=path
  self.db=sqlite3.connect(path,check_same_thread=False); self.lock=threading.Lock()
  self.db.execute('''CREATE TABLE IF NOT EXISTS users(
   id INTEGER PRIMARY KEY,name TEXT UNIQUE,token TEXT UNIQUE,quota INTEGER DEFAULT 0,
   used INTEGER DEFAULT 0,expiry INTEGER DEFAULT 0,enabled INTEGER DEFAULT 1,created INTEGER)''')
  self.db.execute('CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT)')
  cols=[r[1] for r in self.db.execute('PRAGMA table_info(users)')]
  if 'cfg' not in cols: self.db.execute("ALTER TABLE users ADD COLUMN cfg TEXT DEFAULT ''")
  self.db.commit(); self._pending={}; self._pending_since={}
 def get(self,k,d=None):
  with self.lock:
   r=self.db.execute('SELECT v FROM settings WHERE k=?',(k,)).fetchone(); return r[0] if r else d
 def set(self,k,v):
  with self.lock: self.db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)',(k,str(v))); self.db.commit()
 def user_by_token(self,token):
  self.flush_charges()
  with self.lock:
   r=self.db.execute('SELECT id,name,token,quota,used,expiry,enabled,cfg FROM users WHERE token=?',(token,)).fetchone()
   return dict(zip(('id','name','token','quota','used','expiry','enabled','cfg'),r)) if r else None
 def add_user(self,name,quota_gb,days):
  token='tx_'+base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip('=')
  exp=int(time.time())+days*86400 if days else 0
  with self.lock:
   self.db.execute('INSERT INTO users(name,token,quota,expiry,created) VALUES(?,?,?,?,?)',
    (name,token,int(quota_gb*1024**3),exp,int(time.time()))); self.db.commit()
  return token
 def list_users(self):
  self.flush_charges()
  with self.lock:
   return self._list_users_locked()
 def _list_users_locked(self):
  cols=('id','name','token','quota','used','expiry','enabled','cfg')
  return [dict(zip(cols,r)) for r in self.db.execute('SELECT id,name,token,quota,used,expiry,enabled,cfg FROM users ORDER BY id')]
 def update(self,uid,**kw):
  with self.lock:
   if 'used' in kw: self._pending.pop(uid,None); self._pending_since.pop(uid,None)
   for k,v in kw.items():
    if k in ('quota','used','expiry','enabled','name','cfg'):
     self.db.execute(f'UPDATE users SET {k}=? WHERE id=?',(v,uid))
   self.db.commit()
 def delete(self,uid):
  with self.lock:
   self._pending.pop(uid,None); self._pending_since.pop(uid,None)
   self.db.execute('DELETE FROM users WHERE id=?',(uid,)); self.db.commit()
 def flush_charges(self,force=True):
  # Batched usage accounting: one sqlite commit per >=256KB or >=2s per
  # user instead of one fsync per DNS chunk (big CPU/IO saving under load).
  with self.lock:
   now=time.time(); done=[]
   for uid,n in list(self._pending.items()):
    if force or n>=262144 or now-self._pending_since.get(uid,now)>=2:
     self.db.execute('UPDATE users SET used=used+? WHERE id=?',(n,uid)); done.append(uid)
   for uid in done: self._pending.pop(uid,None); self._pending_since.pop(uid,None)
   if done: self.db.commit()
 def charge(self,uid,n):
  with self.lock:
   if uid not in self._pending: self._pending_since[uid]=time.time()
   self._pending[uid]=self._pending.get(uid,0)+n; pend=self._pending[uid]
   r=self.db.execute('SELECT quota,used,expiry,enabled FROM users WHERE id=?',(uid,)).fetchone()
  if not r: return False
  quota,used,expiry,enabled=r
  if pend>=262144: self.flush_charges(force=False)
  return bool(enabled) and (not quota or used+pend<=quota) and (not expiry or time.time()<expiry)
