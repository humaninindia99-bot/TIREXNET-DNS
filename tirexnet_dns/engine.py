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
import base64, hashlib, json, os, random, socket, sqlite3, struct, threading, time, urllib.parse
from .crypto import keypair, x25519, hkdf, seal, open_

QTYPES={'A':1,'CNAME':5,'MX':15,'TXT':16,'AAAA':28,'SRV':33,'HTTPS':65,'NULL':10}
RTYPES={v:k for k,v in QTYPES.items()}
T_HELLO,T_HACK,T_OPEN,T_DATA,T_CLOSE,T_PING,T_ACK,T_ERR=range(1,9)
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
def labels(data,domain):
 enc=b32e(data); parts=[enc[i:i+50] for i in range(0,len(enc),50)] or ['x']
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
 labels=[]; jumped=False; end=off
 while True:
  l=msg[off]
  if l==0: off+=1; break
  if l&0xC0==0xC0:
   ptr=struct.unpack('!H',msg[off:off+2])[0]&0x3fff
   if not jumped: end=off+2
   off=ptr; jumped=True; continue
  labels.append(msg[off+1:off+1+l].decode('ascii','ignore')); off+=1+l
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
def encode_rdata(qtype,data,domain):
 """Encode downstream bytes into rdata of requested type. Returns (rtype,rdata,consumed)."""
 if qtype==16: # TXT, up to ~1000B
  chunk=data[:900]; enc=b32e(chunk).encode(); rd=b''
  for i in range(0,len(enc),200): s=enc[i:i+200]; rd+=bytes([len(s)])+s
  return 16,rd or b'\0',len(chunk)
 if qtype==28: # AAAA 16B/record handled by caller multi
  chunk=data[:16].ljust(16,b'\0'); return 28,chunk,min(16,len(data))
 if qtype==1:
  chunk=data[:4].ljust(4,b'\0'); return 1,chunk,min(4,len(data))
 if qtype in (5,15,33): # CNAME/MX/SRV: labels
  cap=90; chunk=data[:cap]; name=labels(chunk,'tirexnet.invalid'); rd=b''
  if qtype==15: rd+=struct.pack('!H',10)
  if qtype==33: rd+=struct.pack('!HHH',1,1,53)
  for p in name.split('.'): rd+=bytes([len(p)])+p.encode()
  return qtype,rd+b'\0',len(chunk)
 if qtype==65: # HTTPS: priority + target + params(opaque-ish ALPN param carrying data)
  chunk=data[:300]; rd=struct.pack('!H',1)+b'\0'+struct.pack('!HH',1,len(chunk))+chunk
  return 65,rd,len(chunk)
 # NULL / fallback TXT
 return encode_rdata(16,data,domain)
def decode_answers(msg,domain):
 txid,flags,qs,ans=dns_parse(msg); out=b''
 for name,rt,rdata,off in ans:
  if rt==16:
   i=0; s=b''
   while i<len(rdata): l=rdata[i]; s+=rdata[i+1:i+1+l]; i+=1+l
   out+=b32d(s.decode('ascii','ignore'))
  elif rt in (1,28): out+=rdata
  elif rt in (5,15,33):
   start=off+(2 if rt==15 else 6 if rt==33 else 0)
   nm,_=_read_name(msg,start); out+=unlabels(nm,'tirexnet.invalid')
  elif rt==65:
   # priority2 + target root1 + key2 len2 + data
   if len(rdata)>7: out+=rdata[7:]
 return out
# ---- config URI ----
def make_uri(cfg):
 raw=json.dumps(cfg,separators=(',',':')).encode()
 return 'tirexnet://'+base64.urlsafe_b64encode(raw).decode().rstrip('=')+'#tirexnet'
def parse_uri(uri):
 uri=uri.strip()
 if not uri.startswith('tirexnet://'): raise ValueError('not tirexnet config')
 body=uri[len('tirexnet://'):].split('#')[0]
 cfg=json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4)))
 if cfg.get('tag')!='tirexnet': raise ValueError('bad tag')
 return cfg
# ---- frames ----
def frame(ftype,stream,seq,ack,ackbits,payload=b''):
 return struct.pack('!BHI I I',ftype,stream,seq,ack,ackbits).replace(b' ',b'')+payload
def parse_frame(b):
 ftype,stream,seq,ack,ackbits=struct.unpack('!BHIII',b[:15]); return ftype,stream,seq,ack,ackbits,b[15:]
class Peer:
 """Reliable ordered frame layer over poll/response DNS exchanges."""
 def __init__(self,key_send,key_recv,dir_send):
  self.ks,self.kr=key_send,key_recv; self.dir=dir_send
  self.seq=0; self.recv_next=0; self.recv_buf={}; self.unacked={}; self.lock=threading.Lock()
  self.on_frame=None; self.counter=0
 def nonce(self,dirb,counter): return bytes([dirb])+counter.to_bytes(8,'little')+b'\0\0\0'
 def ackbits(self):
  bits=0
  for i in range(32):
   if self.recv_next+i in self.recv_buf: bits|=1<<i
  return bits
 def make(self,ftype,stream,payload=b'',reliable=True):
  with self.lock:
   seq=self.seq; self.seq+=1; self.counter+=1; ctr=self.counter
   plain=frame(ftype,stream,seq,self.recv_next,self.ackbits(),payload)
   wire=struct.pack('!I',ctr)+seal(self.ks,self.nonce(self.dir,ctr),plain,b'tirexnet')
   if reliable: self.unacked[seq]=(wire,time.time(),0)
   return wire
 def ack_only(self): return self.make(T_ACK,0,b'',reliable=False)
 def receive(self,wire):
  """Returns list of delivered (ftype,stream,payload) in order. Handles FEC parity frame type 0xF0 wrapper."""
  if wire[:1]==b'\xf0': return []  # parity handled by caller recovery if needed
  ctr=struct.unpack('!I',wire[:4])[0]
  plain=open_(self.kr,self.nonce(1-self.dir,ctr),wire[4:],b'tirexnet')
  ftype,stream,seq,ack,ackbits,payload=parse_frame(plain)
  with self.lock:
   for s in list(self.unacked):
    if s<ack or (ack<=s<ack+32 and (ackbits>>(s-ack))&1): del self.unacked[s]
   if seq>=self.recv_next and seq not in self.recv_buf:
    self.recv_buf[seq]=(ftype,stream,payload)
   out=[]
   while self.recv_next in self.recv_buf:
    out.append(self.recv_buf.pop(self.recv_next)); self.recv_next+=1
   return out
 def retransmits(self,rto=1.2):
  now=time.time(); out=[]
  with self.lock:
   for seq,(wire,t,n) in list(self.unacked.items()):
    if now-t>rto:
     self.unacked[seq]=(wire,now,n+1); out.append(wire)
  return out
def fec_parity(wires):
 """XOR parity of equal-padded wires; recover one lost wire from parity+others."""
 m=max(len(w) for w in wires); acc=bytearray(m)
 for w in wires:
  for i,b in enumerate(w): acc[i]^=b
 return b'\xf0'+struct.pack('!H',m)+bytes(acc)
# ---- user DB ----
class DB:
 def __init__(self,path):
  self.path=path
  self.db=sqlite3.connect(path,check_same_thread=False); self.lock=threading.Lock()
  self.db.execute('''CREATE TABLE IF NOT EXISTS users(
   id INTEGER PRIMARY KEY,name TEXT UNIQUE,token TEXT UNIQUE,quota INTEGER DEFAULT 0,
   used INTEGER DEFAULT 0,expiry INTEGER DEFAULT 0,enabled INTEGER DEFAULT 1,created INTEGER)''')
  self.db.execute('CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT)'); self.db.commit()
 def get(self,k,d=None):
  r=self.db.execute('SELECT v FROM settings WHERE k=?',(k,)).fetchone(); return r[0] if r else d
 def set(self,k,v):
  with self.lock: self.db.execute('INSERT OR REPLACE INTO settings VALUES(?,?)',(k,str(v))); self.db.commit()
 def user_by_token(self,token):
  r=self.db.execute('SELECT id,name,token,quota,used,expiry,enabled FROM users WHERE token=?',(token,)).fetchone()
  return dict(zip(('id','name','token','quota','used','expiry','enabled'),r)) if r else None
 def add_user(self,name,quota_gb,days):
  token='tx_'+base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip('=')
  exp=int(time.time())+days*86400 if days else 0
  with self.lock:
   self.db.execute('INSERT INTO users(name,token,quota,expiry,created) VALUES(?,?,?,?,?)',
    (name,token,int(quota_gb*1024**3),exp,int(time.time()))); self.db.commit()
  return token
 def list_users(self):
  cols=('id','name','token','quota','used','expiry','enabled')
  return [dict(zip(cols,r)) for r in self.db.execute('SELECT id,name,token,quota,used,expiry,enabled FROM users ORDER BY id')]
 def update(self,uid,**kw):
  with self.lock:
   for k,v in kw.items():
    if k in ('quota','used','expiry','enabled','name'):
     self.db.execute(f'UPDATE users SET {k}=? WHERE id=?',(v,uid))
   self.db.commit()
 def delete(self,uid):
  with self.lock: self.db.execute('DELETE FROM users WHERE id=?',(uid,)); self.db.commit()
 def charge(self,uid,n):
  with self.lock:
   self.db.execute('UPDATE users SET used=used+? WHERE id=?',(n,uid)); self.db.commit()
   r=self.db.execute('SELECT quota,used,expiry,enabled FROM users WHERE id=?',(uid,)).fetchone()
  if not r: return False
  quota,used,expiry,enabled=r
  return bool(enabled) and (not quota or used<=quota) and (not expiry or time.time()<expiry)
