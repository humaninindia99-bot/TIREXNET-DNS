import base64, hashlib, json, os, socket, struct, threading, time
from concurrent.futures import ThreadPoolExecutor
VERSION='1.3.1'
FEATURES=['fec','parallel','doh','dot','adaptive-mtu','fast-retransmit',
          'compression','qtype-subset','hello-idempotent','session-resume']
from .crypto import keypair, x25519, hkdf, seal, open_
from .engine import *
dns_response_cache=dns_response
class Session:
 def __init__(self,sid,user,peer):
  self.sid=sid; self.user=user; self.peer=peer; self.streams={}; self.out=[]; self.out_bytes=0
  self.lock=threading.Lock(); self.last=time.time(); self.alive=True
  self.half_closed=set(); self.created=time.time(); self.deliver_lock=threading.Lock(); self.pending={}
  self.compression=False; self.zbuf=ZBuffer(); self.queries=0; self.bytes_down=0; self.down_cap=880; self.indexed=False
 def queue(self,wire):
  with self.lock:
   if wire[:1]==b'\xf0' and (self.out_bytes>2*1024*1024 or len(wire)+2>self.down_cap):
    return  # parity that can never fit this session's qtypes: drop, ARQ covers it
   self.out.append(wire); self.out_bytes+=len(wire)
 def send_frame(self,ftype,stream,payload=b''):
  wire=self.peer.make(ftype,stream,payload); self.queue(wire)
  for parity in self.peer.drain_parity(): self.queue(parity)
  return wire
 def queued_bytes(self):
  with self.lock: return self.out_bytes
 def pop(self,cap):
  with self.lock:
   out=[]; n=0; keep=[]
   for w in self.out:
    if n+2+len(w)<=cap: out.append(w); n+=2+len(w)
    else: keep.append(w)
   self.out=keep; self.out_bytes=sum(len(w) for w in keep)
   return out
class Server:
 def __init__(self,domain,db,priv=None,pub=None):
  self.domain=domain; self.db=db
  if priv: self.priv,self.pub=priv,pub
  else: self.priv,self.pub=keypair()
  self.sessions={}; self.lock=threading.Lock(); self.host=None; self._hello_times=[]
  self.stats={'queries':0,'bytes':0,'hellos':0,'errors':0,'dropped':0,
              'rate_limited':0,'started':time.time()}
  self._hello_cache={}; self._ip_hits={}; self.logs=[]; self._log_lock=threading.Lock()
  self.max_sessions=512; self.max_sessions_per_user=16; self.max_streams=128
  self.session_ttl=3600; self._pool=ThreadPoolExecutor(max_workers=64,thread_name_prefix='txdns')
  self._inflight=0; self._tcp_sem=threading.Semaphore(128)
  threading.Thread(target=self._janitor,daemon=True,name='txdns-janitor').start()
 def log(self,level,msg):
  with self._log_lock:
   self.logs.append({'t':int(time.time()),'level':level,'msg':str(msg)[:200]})
   del self.logs[:-200]
 def _janitor(self):
  while True:
   time.sleep(30)
   try:
    self.db.flush_charges(force=False); self._expire_sessions()
   except Exception: pass
 def _expire_sessions(self):
  now=time.time()
  with self.lock:
   dead=[k for k,v in self.sessions.items() if now-v.last>self.session_ttl]
   sess=[self.sessions.pop(k) for k in dead]
  for x in sess:
   x.alive=False
   for sock in list(x.streams.values()):
    try: sock.close()
    except Exception: pass
  if sess: self.log('info','expired %d idle sessions'%len(sess))
 def _rate_ok(self,ip,limit,window=60):
  if not ip: return True
  now=time.time()
  with self.lock:
   hits=[t for t in self._ip_hits.get(ip,[]) if now-t<window]
   if len(hits)>=limit:
    self._ip_hits[ip]=hits; self.stats['rate_limited']+=1; return False
   hits.append(now); self._ip_hits[ip]=hits
   if len(self._ip_hits)>4096:  # bound memory
    self._ip_hits={k:v for k,v in self._ip_hits.items() if v and now-v[-1]<window}
   return True
 def handle_wire(self,wire,qtype,ip=None):
  """wire=decoded qname payload. Returns downstream bytes (length-prefixed wires)."""
  self.stats['queries']+=1
  if wire.startswith(b'TX1H') or wire.startswith(b'TX2H'): return self._hello(wire,ip,qtype)
  if len(wire)<4: return b''
  sid=wire[:4].hex(); sess=self.sessions.get(sid)
  if not sess: return b'TX1Eunknown-session'
  sess.last=time.time(); sess.queries+=1
  # upstream may contain multiple length-prefixed wires
  off=4
  while off+2<=len(wire):
   ln=struct.unpack('!H',wire[off:off+2])[0]; off+=2
   if off+ln>len(wire): break
   w=wire[off:off+ln]; off+=ln
   # serialize receive+dispatch: parallel polls arrive on separate TCP
   # connections and must not write stream bytes to the target out of order
   with sess.deliver_lock:
    try: delivered=sess.peer.receive(w)
    except Exception: continue
    for ftype,stream,payload in delivered: self._frame(sess,ftype,stream,payload)
  # retransmits + queued, cap by qtype downstream capacity
  cap={16:880,10:880,64:290,65:290,5:88,15:88,33:88,28:225,1:120}.get(qtype,200)
  queued=sess.pop(cap)
  retrans=sess.peer.retransmits()
  wires=[]; seen=set()
  for w in retrans[:1]+queued+retrans[1:]:
   if w in seen: continue
   seen.add(w); wires.append(w)
  out=b''; sent=set()
  for w in wires:
   if len(out)+2+len(w)>cap:
    if w not in queued and w not in sent:
     pass  # retransmit that does not fit this qtype: stays unacked, retried on a bigger qtype
    elif w in queued:
     sess.queue(w)  # queued wire crowded out by retransmits: keep it for next poll
    continue
   out+=struct.pack('!H',len(w))+w; sent.add(w)
  if len(out)+37<=cap: # fresh ACK (sentinel seq) so client learns acks
   w=sess.peer.ack_only(); out+=struct.pack('!H',len(w))+w
  if not out: # ACK-only so client learns acks / keepalive
   w=sess.peer.ack_only(); out=struct.pack('!H',len(w))+w
  self.stats['bytes']+=len(out); sess.bytes_down+=len(out)
  return out
 def _hello(self,wire,ip=None,qtype=16):
  now=time.time()
  # Idempotent hello: a retransmitted/hedged hello with the same client
  # ephemeral key returns the SAME session instead of orphaning a new one.
  cpub=wire[4:36]; cache_key=hashlib.sha256(cpub).hexdigest()
  with self.lock:
   hit=self._hello_cache.get(cache_key)
   if hit and now-hit[1]<90: return hit[0]
   self._hello_times=[t for t in self._hello_times if now-t<60]
   if len(self._hello_times)>=600:
    self.stats['rate_limited']+=1; return b'TX1Erate-limited'
   self._hello_times.append(now)
  if ip and not self._rate_ok('hello:'+ip,120):
   return b'TX1Erate-limited'
  # TX1H/TX2H + client_eph_pub32 + seal(shared, token[\n features-json])
  try:
   shared=x25519(self.priv,cpub)
   key=hkdf(shared,info=b'hello')[:32]
   plain=open_(key,b'\0'*12,wire[36:],b'tirexnet-hello')
   token_b,_,feat_b=plain.partition(b'\n'); token=token_b.decode()
   feats={}
   if feat_b:
    try: feats=json.loads(feat_b)
    except Exception: feats={}
  except Exception:
   self.stats['errors']+=1; return b'TX1Ebad-hello'
  user=self.db.user_by_token(token)
  if not user or not user['enabled']:
   self.log('warn','hello rejected: bad/disabled user'); return b'TX1Ebad-user'
  if user['expiry'] and time.time()>user['expiry']: return b'TX1Eexpired'
  if user['quota'] and user['used']>=user['quota']: return b'TX1Equota'
  self._expire_sessions()
  with self.lock:
   mine=[v for v in self.sessions.values() if v.user['id']==user['id']]
   if len(self.sessions)>=self.max_sessions: return b'TX1Eserver-full'
   if len(mine)>=self.max_sessions_per_user:
    idle=[v for v in mine if now-v.last>60]
    if not idle: return b'TX1Etoo-many-sessions'
    old=min(idle,key=lambda v:v.last); old.alive=False
    self.sessions.pop(old.sid,None)
  epriv,epub=keypair(); shared2=x25519(epriv,cpub)
  keys=hkdf(shared2,info=b'session-'+token.encode()[:8],n=64)
  peer=Peer(keys[32:],keys[:32],dir_send=1,fec_n=4)  # client sends dir0
  sid=os.urandom(4); sess=Session(sid.hex(),user,peer)
  sess.compression=bool(feats.get('compression',feats.get('c'))) and wire.startswith(b'TX2H')
  _caps={16:880,10:880,64:290,65:290,28:225,5:88,15:88,33:88,1:120}
  _qlist=feats.get('query_types') or [QCODE_R.get(ch,ch) for ch in str(feats.get('q',''))]
  _qts=[QTYPES[q] for q in _qlist if q in QTYPES]
  sess.indexed=wire.startswith(b'TX2H')
  if _qts: sess.down_cap=max(_caps.get(q,200) for q in _qts)
  with self.lock: self.sessions[sid.hex()]=sess
  self.stats['hellos']+=1
  # Small qtypes (A/CNAME) carry few downstream bytes per answer: keep
  # the hello reply short or it truncates and auth fails.
  feats=FEATURES if wire.startswith(b'TX2H') else ['fec','parallel','doh','adaptive-mtu','fast-retransmit']
  if qtype in (1,5,15,33): feats=['compression'] if sess.compression else []
  info=json.dumps({'sid':sid.hex(),'quota':user['quota'],'used':user['used'],
   'expiry':user['expiry'],'v':3 if wire.startswith(b'TX2H') else 2,
   'features':feats},separators=(',',':')).encode()
  resp=b'TX1A'+epub+seal(key,b'\1'+b'\0'*11,info,b'tirexnet-hello')
  with self.lock:
   if len(self._hello_cache)>256:
    self._hello_cache={k:v for k,v in self._hello_cache.items() if now-v[1]<90}
   self._hello_cache[cache_key]=(resp,now)
  self.log('info','hello ok user=%s compression=%s'%(user['name'],sess.compression))
  return resp
 def _frame(self,sess,ftype,stream,payload):
  if ftype==T_OPEN:
   if stream in sess.streams or stream in sess.pending: return
   if len(sess.streams)+len(sess.pending)>=self.max_streams:
    sess.send_frame(T_ERR,stream,b'too-many-streams'); return
   sess.pending[stream]=[]
   try: host,port=payload.decode().rsplit(':',1); port=int(port)
   except Exception:
    sess.send_frame(T_ERR,stream,b'bad-open'); return
   def run():
    try:
     s=socket.create_connection((host,port),timeout=10); s.settimeout(None)
     s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
     sess.streams[stream]=s
     for chunk in sess.pending.pop(stream,[]):
      s.sendall(chunk)
     if stream in sess.half_closed:
      try: s.shutdown(socket.SHUT_WR)
      except Exception: pass
     while sess.alive:
      # backpressure: pause reading the target while the DNS downstream
      # queue is full, instead of buffering unboundedly in memory
      while (sess.queued_bytes()>1024*1024 or sess.peer.unacked_count()>64) and sess.alive:
       time.sleep(0.05)
      data=s.recv(8192)
      if not data: break
      s.settimeout(0.004)
      try:
       while len(data)<800:
        more=s.recv(8192)
        if not more: break
        data+=more
      except Exception: pass
      s.settimeout(None)
      if not self.db.charge(sess.user['id'],len(data)):
       sess.send_frame(T_ERR,stream,b'quota'); break
      chunk=max(8,min(200,sess.down_cap-43))
      parts=z_chunks(data,chunk) if sess.compression else None
      if parts:
       for part in parts: sess.send_frame(T_DATA_Z,stream,part)
      else:
       for i in range(0,len(data),chunk):
        sess.send_frame(T_DATA,stream,data[i:i+chunk])
    except Exception:
     sess.send_frame(T_ERR,stream,b'connect-failed')
    finally:
     sess.send_frame(T_CLOSE,stream)
     sess.streams.pop(stream,None); sess.half_closed.discard(stream); sess.pending.pop(stream,None)
   threading.Thread(target=run,daemon=True).start()
  elif ftype==T_DATA_Z:
   data=sess.zbuf.feed(stream,payload)
   if data is not None: self._frame(sess,T_DATA,stream,data)
  elif ftype==T_DATA:
   if not self.db.charge(sess.user['id'],len(payload)):
    sess.send_frame(T_ERR,stream,b'quota'); return
   s=sess.streams.get(stream)
   if s:
    try: s.sendall(payload)
    except Exception:
     sess.send_frame(T_ERR,stream,b'send-failed')
   elif stream in sess.pending:
    # DATA pipelined before the target connect finished: buffer, never drop
    if sum(len(c) for c in sess.pending[stream])<1024*1024:
     sess.pending[stream].append(payload)
  elif ftype==T_CLOSE:
   # half-close: stop writing to target but keep delivering its reply
   s=sess.streams.get(stream)
   if s:
    sess.half_closed.add(stream)
    try: s.shutdown(socket.SHUT_WR)
    except Exception: pass
 def status(self):
  with self.lock: sessions=list(self.sessions.values())
  now=time.time()
  return {'domain':self.domain,'sessions':len(sessions),
   'streams':sum(len(x.streams) for x in sessions),
   'queued_bytes':sum(x.queued_bytes() for x in sessions),
   'queries':self.stats['queries'],'bytes':self.stats['bytes'],
   'hellos':self.stats['hellos'],'errors':self.stats['errors'],
   'dropped':self.stats['dropped'],'rate_limited':self.stats['rate_limited'],
   'uptime_s':int(now-self.stats['started']),'version':VERSION,
   'features':FEATURES,
   'session_list':[{'user':x.user['name'],'age_s':int(now-x.created),
     'last_seen_s':int(now-x.last),'streams':len(x.streams),
     'queued_bytes':x.queued_bytes(),'queries':x.queries,
     'compression':x.compression,
     'peer':dict(x.peer.stats)} for x in
     sorted(sessions,key=lambda v:-v.last)[:20]]}
 def _auth_answer(self,msg,name,qtype):
  # Real NS/SOA/A answers for the delegated zone apex + ns host, so public
  # resolvers do not mark the delegation lame (Google: SERVFAIL / EDE 22
  # when an NS query got a TXT tunnel answer).
  dom=self.domain.strip('.').lower(); lname=name.rstrip('.').lower()
  if lname not in (dom,'ns.'+dom): return None
  def enc_name(n):
   out=b''
   for p in n.split('.'): out+=bytes([len(p)])+p.encode()
   return out+b'\0'
  if qtype==2:  # NS
   return dns_response_cache(msg,[(2,enc_name('ns.'+dom))])
  if qtype==6:  # SOA
   rdata=enc_name('ns.'+dom)+enc_name('hostmaster.'+dom)+struct.pack('!IIIII',2026123001,7200,3600,1209600,300)
   return dns_response_cache(msg,[(6,rdata)])
  if qtype==1 and self.host and self.host not in ('0.0.0.0','127.0.0.1'):  # A
   return dns_response_cache(msg,[(1,socket.inet_aton(self.host))])
  if qtype==28:  # AAAA: no v6 glue, empty NOERROR
   return dns_response_cache(msg,[])
  return None
 def handle_dns(self,msg,ip=None,tcp=False):
  try:
   txid,flags,qs,ans=dns_parse(msg); name,qtype=qs[0]
   dom=self.domain.strip('.').lower(); lname=name.rstrip('.').lower()
   # Port-53 multiplex by domain: feed/chat/mtproto zones live on the
   # TirexNet Feed service (127.0.0.1:5300); the tunnel zone stays here.
   parent=dom.split('.',1)[1] if '.' in dom else dom
   feed_zones=('f.'+parent,'c.'+parent,'m.'+parent,'ns-feed.'+parent)
   if any(lname==z or lname.endswith('.'+z) for z in feed_zones):
    return self._forward_feed(msg,tcp=tcp)
   if lname!=dom and not lname.endswith('.'+dom):
    return None  # not our zone: drop (no open TXT oracle / amplification)
   auth=self._auth_answer(msg,name,qtype)
   if auth is not None: return auth
   wire=unlabels(name,self.domain)
   down=self.handle_wire(wire,qtype,ip=ip)
   indexed=wire.startswith(b'TX2H')
   if not indexed and len(wire)>=4:
    sess=self.sessions.get(wire[:4].hex())
    indexed=bool(sess and sess.indexed)
  except Exception:
   return None
  # split downstream across records of requested type
  answers=[]; off=0; total=0
  if not down: down=b'TX1.'
  # Small qtypes (A/AAAA) need many records to carry a hello; bound the
  # total response so we never become an amplifier.
  while off<len(down) and len(answers)<64 and total<1400:
   rt,rdata,used=encode_rdata(qtype,down[off:],self.domain,
                               indexed=indexed,idx=len(answers))
   if used<=0: break
   answers.append((rt,rdata)); off+=used; total+=len(rdata)+12
   if qtype in (16,10): break
  return dns_response(msg,answers)
 def _forward_feed(self,msg,tcp=False):
  # Forward the raw DNS packet to TirexNet Feed on loopback :5300 and
  # return its raw response (works for UDP and TCP callers alike).
  sock=None
  try:
   if tcp and len(msg)>=12:
    # TCP answers must not be truncated: advertise a large EDNS buffer
    # to the feed service (it only echoes the question, OPT is ours).
    ar=struct.unpack('!H',msg[10:12])[0]
    msg=msg[:10]+struct.pack('!H',ar+1)+msg[12:]+b'\x00'+struct.pack('!HHIH',41,4096,0,0)
   sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
   sock.settimeout(4)
   sock.sendto(msg,('127.0.0.1',5300))
   resp,_=sock.recvfrom(65535)
   return resp
  except Exception:
   return None
  finally:
   if sock is not None:
    try: sock.close()
    except Exception: pass
 def serve(self,host='0.0.0.0',port=53):
  self.host=host
  udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); udp.bind((host,port))
  try: udp.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
  except Exception: pass
  def udp_loop():
   while True:
    msg,addr=udp.recvfrom(4096)
    # Bounded worker pool: under flood we drop instead of spawning
    # unbounded threads and melting the CPU (previous 109% CPU bug class).
    with self.lock:
     if self._inflight>=512:
      self.stats['dropped']+=1; continue
     self._inflight+=1
    def job(msg=msg,addr=addr):
     try: self._reply_udp(udp,msg,addr)
     finally:
      with self.lock: self._inflight-=1
    self._pool.submit(job)
  def tcp_loop():
   srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
   srv.bind((host,port)); srv.listen(128)
   while True:
    c,addr=srv.accept()
    if not self._tcp_sem.acquire(blocking=False):
     self.stats['dropped']+=1; c.close(); continue
    def job(c=c,addr=addr):
     try: self._tcp_conn(c,addr[0])
     finally: self._tcp_sem.release()
    threading.Thread(target=job,daemon=True).start()
  threading.Thread(target=udp_loop,daemon=True).start()
  threading.Thread(target=tcp_loop,daemon=True).start()
  self.log('info','dns engine listening %s:%d udp+tcp domain=%s'%(host,port,self.domain))
  return udp
 def _reply_udp(self,udp,msg,addr):
  if not self._rate_ok(addr[0],3000):
   return
  r=self.handle_dns(msg,ip=addr[0])
  if r: udp.sendto(r,addr)
 def _tcp_conn(self,c,ip=None):
  try:
   c.settimeout(30)
   while True:
    hdr=b''
    while len(hdr)<2:
     chunk=c.recv(2-len(hdr))
     if not chunk: return
     hdr+=chunk
    ln=struct.unpack('!H',hdr)[0]
    if ln==0 or ln>4096: return
    msg=b''
    while len(msg)<ln:
     chunk=c.recv(ln-len(msg))
     if not chunk: return
     msg+=chunk
    r=self.handle_dns(msg,ip=ip,tcp=True)
    if r: c.sendall(struct.pack('!H',len(r))+r)
  except Exception: pass
  finally:
   try: c.close()
   except Exception: pass
