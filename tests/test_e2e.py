import socket, threading, time, sys
sys.path.insert(0,'.')
from tirexnet_dns.engine import DB, make_uri, parse_uri
from tirexnet_dns.server import Server
from tirexnet_dns.client import Client
from tirexnet_dns.panel import cfg_for
# echo target
echo=socket.socket(); echo.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); echo.bind(('127.0.0.1',18080)); echo.listen(5)
def echo_loop():
 while True:
  c,_=echo.accept()
  def h(c):
   while True:
    d=c.recv(4096)
    if not d: break
    c.sendall(b'ECHO:'+d)
  threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=echo_loop,daemon=True).start()
db=DB(':memory:'); db.set('domain','t.test')
token=db.add_user('alice',1,30)
srv=Server('t.test',db); srv.serve('127.0.0.1',15353)
user=db.user_by_token(token); cfg=cfg_for(db,srv.pub,user)
cfg['resolvers']=['127.0.0.1:15353']
uri=make_uri(cfg); print(uri[:80]); assert parse_uri(uri)['tag']=='tirexnet'
cl=Client(parse_uri(uri)); print('handshake',cl.connect())
threading.Thread(target=cl.socks5,args=('127.0.0.1',11080),daemon=True).start(); time.sleep(.3)
s=socket.create_connection(('127.0.0.1',11080)); s.sendall(b'\x05\x01\x00'); assert s.recv(2)==b'\x05\x00'
s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01'+ (18080).to_bytes(2,'big')); print('socks reply',s.recv(10).hex())
s.sendall(b'hello tirexnet dns'); s.settimeout(10); data=s.recv(4096); print('got',data)
assert data==b'ECHO:hello tirexnet dns'
print('used bytes',db.user_by_token(token)['used']); print('E2E OK')
