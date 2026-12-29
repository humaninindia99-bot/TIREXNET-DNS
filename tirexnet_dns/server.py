import base64, hashlib, json, os, socket, struct, threading, time
from .crypto import keypair, x25519, hkdf, seal, open_
from .engine import *
class Session:
 def __init__(self,sid,user,peer):
  self.sid=sid; self.user=user; self.peer=peer; self.streams={}; self.out=[]; self.lock=threading.Lock(); self.last=time.time(); self.alive=True
 def queue(self,wire):
  with self.lock: self.out.append(wire)
 def pop(self,cap):
  with self.lock:
   out=[]; n=0
   while self.out and n+len(self.out[0])<=cap:
    w=self.out.pop(0); out.append(w); n+=len(w)+2
   return out
class Server:
 def __init__(self,domain,db,priv=None,pub=None):
  self.domain=domain; self.db=db
  if priv: self.priv,self.pub=priv,pub
  else: self.priv,self.pub=keypair()
  self.sessions={}; self.lock=threading.Lock(); self.stats={'queries':0,'bytes':0}
 def handle_wire(self,wire,qtype):
  """wire=decoded qname payload. Returns downstream bytes (length-prefixed wires)."""
  self.stats['queries']+=1
  if wire.startswith(b'TX1H'): return self._hello(wire)
  if len(wire)<4: return b''
  sid=wire[:4].hex(); sess=self.sessions.get(sid)
  if not sess: return b'TX1Eunknown-session'
  sess.last=time.time()
  # upstream may contain multiple length-prefixed wires
  off=4
  while off+2<=len(wire):
   ln=struct.unpack('!H',wire[off:off+2])[0]; off+=2
   if off+ln>len(wire): break
   w=wire[off:off+ln]; off+=ln
   try: delivered=sess.peer.receive(w)
   except Exception: continue
   for ftype,stream,payload in delivered: self._frame(sess,ftype,stream,payload)
  # retransmits + queued, cap by qtype downstream capacity
  cap={16:880,65:290,5:88,15:88,33:88,28:240,1:60}.get(qtype,200)
  wires=sess.peer.retransmits()+sess.pop(cap)
  out=b''
  for w in wires:
   if len(out)+2+len(w)>cap: sess.queue(w); continue
   out+=struct.pack('!H',len(w))+w
  if not out: # ACK-only so client learns acks / keepalive
   w=sess.peer.ack_only(); out=struct.pack('!H',len(w))+w
  self.stats['bytes']+=len(out)
  return out
 def _hello(self,wire):
  # TX1H + client_eph_pub32 + seal(shared, token)
  try:
   cpub=wire[4:36]; shared=x25519(self.priv,cpub)
   key=hkdf(shared,info=b'hello')[:32]
   token=open_(key,b'\0'*12,wire[36:],b'tirexnet-hello').decode()
  except Exception: return b'TX1Ebad-hello'
  user=self.db.user_by_token(token)
  if not user or not user['enabled']: return b'TX1Ebad-user'
  if user['expiry'] and time.time()>user['expiry']: return b'TX1Eexpired'
  if user['quota'] and user['used']>=user['quota']: return b'TX1Equota'
  epriv,epub=keypair(); shared2=x25519(epriv,cpub)
  keys=hkdf(shared2,info=b'session-'+token.encode()[:8],n=64)
  peer=Peer(keys[32:],keys[:32],dir_send=1)  # client sends dir0
  sid=os.urandom(4); sess=Session(sid.hex(),user,peer)
  with self.lock: self.sessions[sid.hex()]=sess
  info=json.dumps({'sid':sid.hex(),'quota':user['quota'],'used':user['used'],'expiry':user['expiry']}).encode()
  return b'TX1A'+epub+seal(key,b'\1'+b'\0'*11,info,b'tirexnet-hello')
 def _frame(self,sess,ftype,stream,payload):
  if ftype==T_OPEN:
   try: host,port=payload.decode().rsplit(':',1); port=int(port)
   except Exception: return
   def run():
    try:
     s=socket.create_connection((host,port),timeout=15); sess.streams[stream]=s
     while sess.alive:
      data=s.recv(4096)
      if not data: break
      if not self.db.charge(sess.user['id'],len(data)): break
      for i in range(0,len(data),700):
       sess.queue(sess.peer.make(T_DATA,stream,data[i:i+700]))
    except Exception: pass
    finally:
     sess.queue(sess.peer.make(T_CLOSE,stream))
     sess.streams.pop(stream,None)
   threading.Thread(target=run,daemon=True).start()
  elif ftype==T_DATA:
   s=sess.streams.get(stream)
   if s and self.db.charge(sess.user['id'],len(payload)):
    try: s.sendall(payload)
    except Exception: pass
  elif ftype==T_CLOSE:
   s=sess.streams.pop(stream,None)
   if s:
    try: s.close()
    except Exception: pass
 def handle_dns(self,msg):
  try:
   txid,flags,qs,ans=dns_parse(msg); name,qtype=qs[0]
   wire=unlabels(name,self.domain)
   down=self.handle_wire(wire,qtype)
  except Exception:
   return None
  # split downstream across records of requested type
  answers=[]; off=0
  if not down: down=b'TX1.'
  while off<len(down) and len(answers)<16:
   rt,rdata,used=encode_rdata(qtype,down[off:],self.domain)
   if used<=0: break
   answers.append((rt,rdata)); off+=used
   if qtype==16: break
  return dns_response(msg,answers)
 def serve(self,host='0.0.0.0',port=53):
  udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); udp.bind((host,port))
  def udp_loop():
   while True:
    msg,addr=udp.recvfrom(4096)
    threading.Thread(target=lambda: self._reply_udp(udp,msg,addr),daemon=True).start()
  def tcp_loop():
   srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
   srv.bind((host,port)); srv.listen(128)
   while True:
    c,_=srv.accept(); threading.Thread(target=self._tcp_conn,args=(c,),daemon=True).start()
  threading.Thread(target=udp_loop,daemon=True).start()
  threading.Thread(target=tcp_loop,daemon=True).start()
  return udp
 def _reply_udp(self,udp,msg,addr):
  r=self.handle_dns(msg)
  if r: udp.sendto(r,addr)
 def _tcp_conn(self,c):
  try:
   while True:
    hdr=c.recv(2)
    if len(hdr)<2: break
    ln=struct.unpack('!H',hdr)[0]; msg=b''
    while len(msg)<ln: msg+=c.recv(ln-len(msg))
    r=self.handle_dns(msg)
    if r: c.sendall(struct.pack('!H',len(r))+r)
  except Exception: pass
  finally: c.close()
