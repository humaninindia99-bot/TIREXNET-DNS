import argparse, base64, json, os, sys, threading
from .engine import DB, parse_uri, make_uri
from .server import Server
from .client import Client, scan_resolvers, IR_RESOLVERS, GLOBAL_RESOLVERS
from .panel import serve_panel, cfg_for
def main():
 ap=argparse.ArgumentParser(prog='tirexnet-dns'); sub=ap.add_subparsers(dest='cmd',required=True)
 s=sub.add_parser('server'); s.add_argument('--domain',required=True); s.add_argument('--db',default='/opt/tirexnet-dns/db.sqlite')
 s.add_argument('--port',type=int,default=53); s.add_argument('--panel-port',type=int,default=2087)
 s.add_argument('--admin-password',default=os.environ.get('TIREXNET_ADMIN_PASSWORD','admin'))
 c=sub.add_parser('client'); c.add_argument('config',nargs='?',default=''); c.add_argument('--socks',type=int,default=1080)
 st=sub.add_parser('selftest')
 u=sub.add_parser('user'); u.add_argument('action',choices=['add','list']); u.add_argument('name',nargs='?')
 u.add_argument('--gb',type=float,default=50); u.add_argument('--days',type=int,default=30)
 u.add_argument('--db',default='/opt/tirexnet-dns/db.sqlite'); u.add_argument('--domain',default='')
 sc=sub.add_parser('scan'); sc.add_argument('domain')
 a=ap.parse_args()
 if a.cmd=='scan':
  for r in scan_resolvers(a.domain): print(r)
 elif a.cmd=='selftest':
  from .selftest import run_selftest; run_selftest(); print('SELFTEST OK')
 elif a.cmd=='client':
  # config may be a file path or $TIREXNET_CONFIG so the token never
  # has to appear in argv / shell history
  raw=a.config or os.environ.get('TIREXNET_CONFIG','')
  if raw and os.path.exists(raw): raw=open(raw).read().strip()
  cfg=parse_uri(raw); cl=Client(cfg); print('connected',cl.connect()); print(cl.status()); cl.socks5(port=a.socks)
 elif a.cmd=='user':
  db=DB(a.db)
  if a.domain: db.set('domain',a.domain)
  if a.action=='add':
   token=db.add_user(a.name,a.gb,a.days); print('token',token)
  else:
   for usr in db.list_users(): print(usr)
 elif a.cmd=='server':
  os.makedirs(os.path.dirname(a.db) or '.',exist_ok=True); db=DB(a.db); db.set('domain',a.domain)
  if not db.get('resolvers'): db.set('resolvers',json.dumps(IR_RESOLVERS+GLOBAL_RESOLVERS))
  priv_b64=db.get('server_priv')
  if priv_b64:
   priv=base64.b64decode(priv_b64)
   from .crypto import x25519; pub=x25519(priv,(9).to_bytes(32,'little'))
   srv=Server(a.domain,db,priv,pub)
  else:
   srv=Server(a.domain,db); db.set('server_priv',base64.b64encode(srv.priv).decode())
  print('TIREXNET DNS domain',a.domain,'pubkey',base64.urlsafe_b64encode(srv.pub).decode().rstrip('='))
  print('Panel http://0.0.0.0:%d  DNS udp/tcp %d'%(a.panel_port,a.port))
  threading.Thread(target=serve_panel,args=(db,srv.pub,'0.0.0.0',a.panel_port,a.admin_password,srv),daemon=True).start()
  srv.serve(port=a.port)
  threading.Event().wait()
if __name__=='__main__': main()
