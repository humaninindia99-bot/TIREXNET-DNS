import base64, json, os, random, socket, struct, threading, time
from .crypto import keypair, x25519, hkdf, seal, open_
from .engine import *
IR_RESOLVERS=['217.218.127.127','217.218.155.155','185.51.200.2','178.22.122.100','185.55.226.26','5.202.100.100','85.15.1.14','2.188.21.20']
GLOBAL_RESOLVERS=['8.8.8.8','1.1.1.1','9.9.9.9','8.8.4.4','1.0.0.1']
class Resolver:
 def __init__(self,addr):
  self.host,self.port=(addr.rsplit(':',1)+['53'])[:2] if ':' in addr else (addr,'53')
  self.port=int(self.port); self.score=1.0; self.rtt=0.3; self.fails=0
 def query(self,msg,timeout=3.0,tcp=False):
  t=time.time()
  if tcp:
   with socket.create_connection((self.host,self.port),timeout=timeout) as s:
    s.sendall(struct.pack('!H',len(msg))+msg); hdr=s.recv(2)
    ln=struct.unpack('!H',hdr)[0]; data=b''
    while len(data)<ln: data+=s.recv(ln-len(data))
  else:
   s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout)
   s.sendto(msg,(self.host,self.port)); data,_=s.recvfrom(8192); s.close()
  self.rtt=0.8*self.rtt+0.2*(time.time()-t); self.score=min(2,self.score+0.05); self.fails=0
  return data
class Client:
 def __init__(self,cfg):
  self.cfg=cfg; self.domain=cfg['domain']; self.token=cfg['token']
  self.server_pub=base64.urlsafe_b64decode(cfg['pubkey']+'==')
  resolvers=cfg.get('resolvers') or (IR_RESOLVERS+GLOBAL_RESOLVERS)
  self.resolvers=[Resolver(r) for r in resolvers]
  self.qtypes=[QTYPES[q] for q in cfg.get('query_types',['TXT','AAAA','HTTPS','CNAME','MX','SRV','A'])]
  self.mtu=cfg.get('mtu',110); self.tcp_mode=cfg.get('dns_tcp','auto')  # auto|on|only|off
  self.peer=None; self.sid=None; self.streams={}; self.next_stream=1
  self.out=[]; self.lock=threading.Lock(); self.alive=False; self.qi=0
  self.stats={'up':0,'down':0,'queries':0}
 def _exchange(self,wire,qtype=None):
  """Multipath: try best resolvers, rotate qtype, UDP->TCP fallback."""
  qtype=qtype or self.qtypes[self.qi%len(self.qtypes)]; self.qi+=1
  name=labels(wire,self.domain)
  if len(name)>240: raise ValueError('qname too long, lower mtu')
  txid,msg=dns_query(name,qtype)
  last=None
  for r in sorted(self.resolvers,key=lambda x:-x.score)[:4]:
   for tcp in ([True] if self.tcp_mode=='only' else [False,True] if self.tcp_mode in('auto','on') else [False]):
    try:
     resp=r.query(msg,timeout=2.5,tcp=tcp)
     down=decode_answers(resp,self.domain)
     if down: self.stats['queries']+=1; return down
    except Exception as e:
     last=e; r.fails+=1; r.score=max(0.05,r.score*0.7)
  raise ConnectionError(f'all resolvers failed: {last}')
 def connect(self):
  priv,pub=keypair(); shared=x25519(priv,self.server_pub)
  key=hkdf(shared,info=b'hello')[:32]
  wire=b'TX1H'+pub+seal(key,b'\0'*12,self.token.encode(),b'tirexnet-hello')
  down=self._exchange(wire,QTYPES['TXT'])
  if down.startswith(b'TX1E'): raise ConnectionError(down.decode())
  if not down.startswith(b'TX1A'): raise ConnectionError('bad handshake')
  epub=down[4:36]; info=json.loads(open_(key,b'\1'+b'\0'*11,down[36:],b'tirexnet-hello'))
  self.sid=bytes.fromhex(info['sid']); self.info=info
  keys=hkdf(x25519(priv,epub),info=b'session-'+self.token.encode()[:8],n=64)
  self.peer=Peer(keys[:32],keys[32:],dir_send=0); self.alive=True
  threading.Thread(target=self._pump,daemon=True).start()
  return info
 def send_frame(self,ftype,stream,payload=b''):
  # split payload to fit qname mtu
  cap=max(30,self.mtu-41)
  if ftype==T_DATA and len(payload)>cap:
   for i in range(0,len(payload),cap): self.send_frame(ftype,stream,payload[i:i+cap])
   return
  wire=self.peer.make(ftype,stream,payload)
  with self.lock: self.out.append(wire)
 def _pump(self):
  idle=0
  while self.alive:
   with self.lock: wires,self.out=self.out,[]
   wires+=self.peer.retransmits(rto=1.5)
   # pack wires into one query up to mtu
   payload=bytearray(self.sid); rest=[]
   for w in wires:
    if len(payload)+2+len(w)<=self.mtu: payload+=struct.pack('!H',len(w))+w
    else: rest.append(w)
   with self.lock: self.out=rest+self.out
   if len(payload)==4 and idle<2:
    idle+=1; time.sleep(0.05); continue
   idle=0
   try:
    down=self._exchange(bytes(payload))
    self.stats['up']+=len(payload); self.stats['down']+=len(down)
    off=0
    while off+2<=len(down):
     ln=struct.unpack('!H',down[off:off+2])[0]; off+=2
     if off+ln>len(down): break
     w=down[off:off+ln]; off+=ln
     try: delivered=self.peer.receive(w)
     except Exception: continue
     for ftype,stream,data in delivered: self._frame(ftype,stream,data)
   except Exception:
    time.sleep(0.4)
 def _frame(self,ftype,stream,data):
  s=self.streams.get(stream)
  if ftype==T_DATA and s:
   try: s.sendall(data)
   except Exception: pass
  elif ftype==T_CLOSE and s:
   try: s.shutdown(socket.SHUT_RDWR)
   except Exception: pass
   self.streams.pop(stream,None)
 def open_stream(self,host,port,local_sock):
  sid=self.next_stream; self.next_stream+=1; self.streams[sid]=local_sock
  self.send_frame(T_OPEN,sid,f'{host}:{port}'.encode()); return sid
 def socks5(self,host='127.0.0.1',port=1080):
  srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
  srv.bind((host,port)); srv.listen(128); print(f'TIREXNET DNS SOCKS5 {host}:{port}')
  while True:
   c,_=srv.accept(); threading.Thread(target=self._socks_conn,args=(c,),daemon=True).start()
 def _socks_conn(self,c):
  try:
   ver,n=c.recv(2); c.recv(n); c.sendall(b'\x05\x00')
   req=c.recv(4)
   if req[1]!=1: c.sendall(b'\x05\x07\x00\x01\0\0\0\0\0\0'); return
   atyp=req[3]
   if atyp==1: host=socket.inet_ntoa(c.recv(4))
   elif atyp==3: ln=c.recv(1)[0]; host=c.recv(ln).decode()
   elif atyp==4: host=socket.inet_ntop(socket.AF_INET6,c.recv(16))
   else: return
   port=struct.unpack('!H',c.recv(2))[0]
   sid=self.open_stream(host,port,c)
   c.sendall(b'\x05\x00\x00\x01\0\0\0\0\0\0')
   while True:
    data=c.recv(8192)
    if not data: break
    self.send_frame(T_DATA,sid,data)
   self.send_frame(T_CLOSE,sid)
  except Exception: pass
  finally:
   try: c.close()
   except Exception: pass
def scan_resolvers(domain,resolvers=None,timeout=2.0):
 """EDNS + hijack probe: returns [(resolver,ok,rtt,note)]"""
 out=[]
 for addr in (resolvers or IR_RESOLVERS+GLOBAL_RESOLVERS):
  r=Resolver(addr); t=time.time()
  try:
   name='txprobe.'+domain; txid,msg=dns_query(name,QTYPES['TXT'])
   resp=r.query(msg,timeout=timeout); down=decode_answers(resp,domain)
   out.append((addr,bool(down),round(time.time()-t,3),'ok' if down else 'no-answer'))
  except Exception as e: out.append((addr,False,round(time.time()-t,3),str(e)[:60]))
 return out
