import base64, hashlib, hmac, html, json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from .engine import make_uri
from .client import IR_RESOLVERS, GLOBAL_RESOLVERS
from . import updater

# TIREXNET DNS panel — UI matched to the TIREXNET mini-app (burgundy/orange/cream, neo-brutalist cards):
# near-black surfaces, neon-green brand accent, rounded cards, pill status,
# bottom-sheet-like forms. ECC principles: clear hierarchy, high contrast,
# 44px touch targets, visible focus, loading/empty/error states,
# reduced-motion support, no decorative gradients/glow/emoji icons.
CSS = """
*{box-sizing:border-box}html{color-scheme:light}
body{margin:0;background:#c8d0c2;color:#1d2420;font:15px/1.7 system-ui,'Segoe UI',Tahoma,sans-serif}
a{color:#8e1f47}button,input,textarea{font:inherit}
:focus-visible{outline:3px solid #f59e2e;outline-offset:2px}
.wrap{max-width:1080px;margin:0 auto;padding:18px 16px 110px}
.top{position:sticky;top:0;z-index:5;background:#c8d0c2;border-bottom:2px solid #1d2420}
.top-in{max-width:1080px;margin:0 auto;padding:12px 16px;display:flex;align-items:center;gap:12px}
.logo{width:46px;height:46px;border-radius:14px;background:#8e1f47;border:2px solid #1d2420;
 box-shadow:3px 3px 0 #1d2420;display:grid;place-items:center;direction:ltr;white-space:nowrap;
 font-weight:900;font-size:24px;color:#fff;letter-spacing:-2px}
.logo b{color:#f59e2e;font-weight:900}
.brand{font-weight:900;font-size:19px;letter-spacing:2px;line-height:1.2}
.brand small{display:block;color:#4c5a50;font-weight:600;font-size:12px;letter-spacing:0}
.sp{flex:1}.chip{border:2px solid #1d2420;background:#f2f3ec;color:#1d2420;border-radius:999px;
 padding:4px 12px;font-size:12.5px;font-weight:700;white-space:nowrap;box-shadow:2px 2px 0 #1d2420}
.chip i{display:inline-block;width:8px;height:8px;border-radius:50%;background:#5c7a00;margin-inline-end:6px}
h1{font-size:26px;margin:20px 0 2px;font-weight:900}.sub{color:#44534a;margin:0 0 16px}
.hero{background:#202622;color:#f2f3ec;border:2px solid #1d2420;border-radius:28px;
 box-shadow:5px 5px 0 #1d2420;padding:24px;margin-bottom:16px}
.hero .lbl{color:#c8d0c2;font-size:13px}.hero .big{font-size:40px;font-weight:900;line-height:1.25}
.hero .big small{font-size:18px;color:#f59e2e}.hero p{color:#c8d0c2;margin:4px 0 18px}
.hero .rowbtn{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.tiles{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:16px}
.tile{border:2px solid #1d2420;border-radius:26px;box-shadow:4px 4px 0 #1d2420;
 padding:20px;text-align:center;text-decoration:none;color:#1d2420;font-weight:800;background:#f2f3ec}
.tile .ic{width:58px;height:58px;margin:0 auto 10px;border-radius:18px;border:2px solid #1d2420;
 background:#e7eadf;display:grid;place-items:center;font-size:26px}
.tile.burg{background:#8e1f47;color:#fff}.tile.burg .ic{background:#f59e2e;color:#1d2420}
.tile.orange{background:#f59e2e}.tile.olive{background:#5c7a00;color:#fff}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.stat{background:#f2f3ec;border:2px solid #1d2420;border-radius:20px;box-shadow:3px 3px 0 #1d2420;padding:16px}
.stat b{font-size:26px;display:block;line-height:1.2}.stat span{color:#5a6a5f;font-size:13px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.card{background:#f2f3ec;border:2px solid #1d2420;border-radius:24px;box-shadow:4px 4px 0 #1d2420;padding:18px}
.card h2{font-size:16px;margin:0 0 4px}.card p{color:#5a6a5f;font-size:13px;margin:0 0 14px}
label{display:block;font-size:13px;color:#44534a;font-weight:700;margin-bottom:6px}
input,textarea{width:100%;background:#fff;border:2px solid #1d2420;border-radius:14px;
 color:#1d2420;padding:11px 13px;min-height:46px}
input:focus,textarea:focus{border-color:#8e1f47;outline:none}
.row{display:grid;grid-template-columns:1fr 1fr;gap:10px}.field{margin-bottom:12px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:46px;
 border-radius:16px;border:2px solid #1d2420;background:#f2f3ec;color:#1d2420;box-shadow:3px 3px 0 #1d2420;
 padding:10px 16px;cursor:pointer;font-weight:800;text-decoration:none}
.btn:active{transform:translate(2px,2px);box-shadow:1px 1px 0 #1d2420}
.btn.primary{background:#f59e2e;color:#1d2420;width:100%}
.btn.burg{background:#8e1f47;color:#fff;width:100%}
.btn.danger{color:#b00020}.btn.sm{white-space:nowrap;min-height:40px;padding:7px 12px;font-size:13px;border-radius:13px}
.search{margin:6px 0 14px}
.user{background:#f2f3ec;border:2px solid #1d2420;border-radius:24px;box-shadow:4px 4px 0 #1d2420;padding:16px 18px;margin-bottom:14px}
.uhead{display:flex;align-items:center;gap:12px}
.avatar{width:46px;height:46px;border-radius:16px;background:#8e1f47;color:#fff;border:2px solid #1d2420;
 display:grid;place-items:center;font-weight:900;font-size:19px;text-transform:uppercase}
.uname{font-weight:900;font-size:16.5px}.umeta{color:#5a6a5f;font-size:12.5px}
.pill{margin-inline-start:auto;border:2px solid #1d2420;border-radius:999px;padding:3px 12px;font-size:12px;font-weight:800}
.pill.on{background:#d9e6b8;color:#3d5200}.pill.off{background:#f3c6d4;color:#8e1f47}
.bar{height:12px;background:#fff;border:2px solid #1d2420;border-radius:99px;overflow:hidden;margin:14px 0 8px}
.bar i{display:block;height:100%;background:#5c7a00}
.bar.hot i{background:#f59e2e}.bar.full i{background:#b00020}
.usage{display:flex;justify-content:space-between;color:#5a6a5f;font-size:13px}
.cfg{display:flex;gap:8px;margin-top:12px}.cfg input{direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#8e1f47}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.actions form{margin:0}
.empty{border:2px dashed #1d2420;border-radius:24px;padding:38px 20px;text-align:center;color:#44534a;background:#e7eadf}
.login{min-height:100dvh;display:grid;place-items:center;padding:20px}
.login .card{width:min(400px,100%);padding:30px 26px;text-align:center}
.login .logo{width:68px;height:68px;border-radius:20px;font-size:38px;margin:0 auto 16px}
.login h1{margin:0 0 4px;font-size:22px;letter-spacing:2px}
.err{background:#f3c6d4;color:#8e1f47;border:2px solid #8e1f47;border-radius:14px;padding:10px;margin-bottom:12px;font-size:13.5px;font-weight:700}
.upd{margin-bottom:14px}.upd .ver{font-family:ui-monospace,Consolas,monospace;direction:ltr}
.upd.new{border-color:#8e1f47;background:#f7e3ec}
.switch{display:flex;align-items:center;gap:10px;font-weight:800}
.switch input{width:auto;min-height:auto;accent-color:#8e1f47;transform:scale(1.4)}
.bottomnav{position:fixed;bottom:0;inset-inline:0;z-index:6;background:#f2f3ec;border-top:2px solid #1d2420;
 display:grid;grid-template-columns:repeat(4,1fr);max-width:1080px;margin:auto}
.bottomnav a{padding:12px 4px;text-align:center;text-decoration:none;color:#1d2420;font-weight:800;font-size:13px}
.bottomnav a.on{background:#8e1f47;color:#fff}
.toast{position:fixed;bottom:84px;inset-inline:0;margin:auto;width:max-content;max-width:90vw;
 background:#5c7a00;color:#fff;border:2px solid #1d2420;border-radius:999px;padding:10px 20px;
 opacity:0;pointer-events:none;transition:opacity .25s;font-weight:800;z-index:9;box-shadow:3px 3px 0 #1d2420}
.toast.show{opacity:1}
@media(max-width:760px){.stats{grid-template-columns:1fr 1fr}.grid{grid-template-columns:1fr}
 .chip.domain{display:none}h1{font-size:22px}.hero .big{font-size:32px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
"""
JS = """
function copyCfg(btn){var i=btn.parentElement.querySelector('input');i.select();
 (navigator.clipboard?navigator.clipboard.writeText(i.value):Promise.reject())
 .catch(function(){document.execCommand('copy')}).finally(function(){
  var t=document.getElementById('toast');t.classList.add('show');
  setTimeout(function(){t.classList.remove('show')},1800)})}
function filterUsers(q){q=q.trim().toLowerCase();var n=0;
 document.querySelectorAll('.user').forEach(function(c){
  var show=!q||c.dataset.name.indexOf(q)>-1;c.style.display=show?'':'none';if(show)n++});
 document.getElementById('noResult').style.display=n?'none':'block'}
"""
def page(title, body, authed=False, domain=''):
    top = ''
    if authed:
        top = f"""<header class=top><div class=top-in>
        <div class=logo><span>T<b>X</b></span></div>
        <div class=brand>TIREXNET DNS<small>پنل مدیریت کانفیگ</small></div>
        <div class=sp></div>
        <span class="chip domain"><i></i>{html.escape(domain or '—')}</span>
        <a class="btn sm" href=/logout>خروج</a></div></header>"""
    nav = ('<nav class=bottomnav><a class=on href=/>خانه</a><a href=#users>کاربرها</a>'
           '<a href=#create>ساخت کانفیگ</a><a href=#update>آپدیت</a></nav>') if authed else ''
    return (f"<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{title}</title><style>{CSS}</style></head><body>{top}{body}"
            f"{nav}<div class=toast id=toast>کانفیگ کپی شد</div><script>{JS}</script></body></html>")

def cfg_for(db,server_pub,user):
 domain=db.get('domain','t.example.com')
 return {'v':1,'tag':'tirexnet','name':user['name'],'domain':domain,
  'pubkey':base64.urlsafe_b64encode(server_pub).decode().rstrip('='),
  'token':user['token'],'resolvers':json.loads(db.get('resolvers',json.dumps(IR_RESOLVERS+GLOBAL_RESOLVERS))),
  'query_types':['TXT','AAAA','HTTPS','CNAME','MX','SRV','A'],'mtu':110,'dns_tcp':'auto',
  'mode':'nin','quota':user['quota'],'expiry':user['expiry']}

def make_handler(db,server_pub,admin_hash):
 class H(BaseHTTPRequestHandler):
  def log_message(self,*a): pass
  def _auth(self):
   c=self.headers.get('Cookie','')
   return 'tx_admin='+admin_hash[:32] in c
  def _send(self,body,code=200,ctype='text/html; charset=utf-8',extra=None):
   b=body.encode() if isinstance(body,str) else body
   self.send_response(code); self.send_header('Content-Type',ctype)
   self.send_header('Content-Length',str(len(b)))
   for k,v in (extra or {}).items(): self.send_header(k,v)
   self.end_headers(); self.wfile.write(b)
  def _login(self,err=''):
   e=f"<div class=err>{err}</div>" if err else ''
   self._send(page('ورود — TIREXNET DNS', f"""<main class=login><form class=card method=post action=/login>
    <div class=logo><span>T<b>X</b></span></div><h1>TIREXNET DNS</h1>
    <p>برای مدیریت کاربرها و کانفیگ‌ها وارد شو</p>{e}
    <div class=field style=text-align:right><label>رمز پنل</label>
    <input name=password type=password placeholder='••••••••' autocomplete=current-password required autofocus></div>
    <button class="btn primary">ورود به پنل</button></form></main>"""))
  def do_GET(self):
   u=urlparse(self.path)
   if u.path=='/sub':
    token=parse_qs(u.query).get('token',[''])[0]; user=db.user_by_token(token)
    if not user: return self._send('not found',404)
    uri=make_uri(cfg_for(db,server_pub,user))
    return self._send(uri,ctype='text/plain',extra={
     'Subscription-Userinfo':f"upload=0; download={user['used']}; total={user['quota']}; expire={user['expiry']}",
     'Profile-Title':'TIREXNET DNS'})
   if u.path=='/logout':
    return self._send('<meta http-equiv=refresh content="0;url=/">',
     extra={'Set-Cookie':'tx_admin=; HttpOnly; Path=/; Max-Age=0'})
   if not self._auth(): return self._login()
   users=db.list_users(); domain=db.get('domain','')
   active=sum(1 for x in users if x['enabled'])
   total_used=sum(x['used'] for x in users)/1024**3
   cards=''
   for usr in users:
    uri=make_uri(cfg_for(db,server_pub,usr))
    quota_gb=usr['quota']/1024**3; used_gb=usr['used']/1024**3
    pct=min(100,used_gb/quota_gb*100) if quota_gb else 0
    barcls='full' if pct>=100 else ('hot' if pct>=80 else '')
    exp=time.strftime('%Y-%m-%d',time.localtime(usr['expiry'])) if usr['expiry'] else 'بدون انقضا'
    days_left=''
    if usr['expiry']:
     d=max(0,int((usr['expiry']-time.time())/86400)); days_left=f" · {d} روز مانده"
    cards+=f"""<article class=user data-name="{html.escape(usr['name'].lower())}">
     <div class=uhead><div class=avatar>{html.escape(usr['name'][:1] or '?')}</div>
     <div><div class=uname>{html.escape(usr['name'])}</div>
     <div class=umeta>#{usr['id']} · انقضا {exp}{days_left}</div></div>
     <span class="pill {'on' if usr['enabled'] else 'off'}">{'فعال' if usr['enabled'] else 'خاموش'}</span></div>
     <div class="bar {barcls}"><i style="width:{pct:.0f}%"></i></div>
     <div class=usage><span>{used_gb:.2f} گیگ مصرف شده</span>
     <span>{(f'{quota_gb:.0f} گیگ' if quota_gb else 'نامحدود')}</span></div>
     <div class=cfg><input readonly value="{html.escape(uri)}" onclick=this.select() aria-label='کانفیگ tirexnet'>
     <button class="btn sm" type=button onclick=copyCfg(this)>کپی کانفیگ</button></div>
     <div class=actions>
     <form method=post action=/toggle><input type=hidden name=id value={usr['id']}>
     <button class="btn sm">{'خاموش کن' if usr['enabled'] else 'روشن کن'}</button></form>
     <form method=post action=/reset><input type=hidden name=id value={usr['id']}>
     <button class="btn sm">ریست مصرف</button></form>
     <form method=post action=/delete onsubmit="return confirm('کاربر حذف شود؟')">
     <input type=hidden name=id value={usr['id']}>
     <button class="btn sm danger">حذف کاربر</button></form></div></article>"""
   if not users:
    cards='<div class=empty>هنوز کاربری ساخته نشده.<br>از فرم بالا اولین کاربر و کانفیگ tirexnet رو بساز.</div>'
   upd=db.get('update_info',''); auto=db.get('auto_update','0')=='1'
   try: upd=json.loads(upd) if upd else {}
   except Exception: upd={}
   upd_banner=(f"<div class='card upd new'><h2>نسخه جدید آماده است</h2>"
    f"<p>نسخه فعلی <span class=ver>{updater.VERSION} ({html.escape(upd.get('current',''))})</span> ← "
    f"جدید <span class=ver>{html.escape(upd.get('latest',''))}</span> {html.escape(upd.get('message',''))}</p>"
    f"<form method=post action=/update/apply onsubmit=\"return confirm('آپدیت نصب و پنل ری‌استارت شود؟')\">"
    f"<button class='btn burg'>نصب آپدیت و ری‌استارت</button></form></div>") if upd.get('update_available') else ''
   body=f"""<main class=wrap>
    <h1>سلام، ادمین</h1><p class=sub>مدیریت سرویس‌ها و کانفیگ‌های TIREXNET DNS در یک جا.</p>
    <section class=hero><div class=lbl>مصرف کل کاربران</div>
     <div class=big>{total_used:.1f} <small>گیگ</small></div>
     <p>{len(users)} کاربر · {active} فعال · دامنه <span dir=ltr>{html.escape(domain or '—')}</span></p>
     <div class=rowbtn><a class="btn primary" href=#create>ساخت کانفیگ</a>
     <a class=btn href=#users>کاربرهای من</a></div></section>
    <section class=tiles>
     <a class="tile burg" href=#create><div class=ic>▦</div>ساخت کاربر جدید</a>
     <a class=tile href=#users><div class=ic>☰</div>کاربرهای من</a>
     <a class="tile orange" href=#settings><div class=ic>⚙</div>تنظیمات تونل</a>
     <a class=tile href=#update><div class=ic>⬆</div>آپدیت پنل</a>
    </section>
    {upd_banner}
    <section class="card upd" id=update><h2>آپدیت خودکار</h2>
     <p>مثل 3x-ui و پاسارگاد: نسخه جدید از گیت‌هاب چک می‌شه، با یک کلیک نصب و سرویس ری‌استارت می‌شه. نسخه فعلی: <span class=ver>{updater.VERSION}</span></p>
     <div class=row>
      <form method=post action=/update/check><button class="btn primary">چک کردن آپدیت</button></form>
      <form method=post action=/update/toggle><label class=switch>
       <input type=checkbox name=auto value=1 {'checked' if auto else ''} onchange=this.form.submit()> آپدیت خودکار (هر ۶ ساعت)</label></form>
     </div></section>
    <section class=stats>
     <div class=stat><b>{len(users)}</b><span>کاربر</span></div>
     <div class=stat><b>{active}</b><span>فعال</span></div>
     <div class=stat><b>{total_used:.1f}</b><span>گیگ مصرف کل</span></div>
     <div class=stat><b style=font-size:17px;padding-top:7px dir=ltr>{html.escape(domain or '—')}</b><span>دامنه تونل</span></div>
    </section>
    <section class=grid>
     <form class=card id=create method=post action=/add><h2>ساخت کاربر جدید</h2>
      <p>کانفیگ tirexnet بلافاصله بعد از ساخت آماده کپی است.</p>
      <div class=field><label>نام کاربر</label><input name=name required placeholder='مثلاً ali'></div>
      <div class=row>
       <div class=field><label>حجم (گیگ)</label><input name=gb type=number min=0 step=any value=50></div>
       <div class=field><label>مدت (روز)</label><input name=days type=number min=0 value=30></div>
      </div><button class="btn primary">ساخت کاربر + کانفیگ</button></form>
     <form class=card id=settings method=post action=/settings><h2>تنظیمات تونل</h2>
      <p>دامنه‌ای که NS آن به این سرور اشاره می‌کند و لیست ریزالورها.</p>
      <div class=field><label>دامنه تونل</label>
      <input name=domain dir=ltr style=text-align:left value="{html.escape(domain)}" placeholder='t.example.com'></div>
      <div class=field><label>ریزالورها (JSON)</label>
      <input name=resolvers dir=ltr style=text-align:left value='{html.escape(db.get('resolvers','[]'))}'></div>
      <button class="btn primary">ذخیره تنظیمات</button></form>
    </section>
    <div id=users></div><input class=search type=search placeholder='جستجوی کاربر…' oninput=filterUsers(this.value) aria-label='جستجوی کاربر'>
    {cards}
    <div class=empty id=noResult style=display:none>کاربری با این اسم پیدا نشد.</div>
   </main>"""
   self._send(page('TIREXNET DNS — پنل', body, authed=True, domain=domain))
  def do_POST(self):
   ln=int(self.headers.get('Content-Length',0)); form=parse_qs(self.rfile.read(ln).decode())
   g=lambda k,d='': form.get(k,[d])[0]
   if self.path=='/login':
    h=hashlib.sha256(g('password').encode()).hexdigest()
    if hmac.compare_digest(h,admin_hash):
     return self._send('<meta http-equiv=refresh content="0;url=/">',
      extra={'Set-Cookie':f'tx_admin={admin_hash[:32]}; HttpOnly; Path=/'})
    return self._login('رمز اشتباه است، دوباره تلاش کن.')
   if not self._auth(): return self._send('login',403)
   if self.path=='/add': db.add_user(g('name'),float(g('gb','0')),int(g('days','0')))
   elif self.path=='/delete': db.delete(int(g('id')))
   elif self.path=='/reset': db.update(int(g('id')),used=0)
   elif self.path=='/toggle':
    uid=int(g('id')); u=[x for x in db.list_users() if x['id']==uid][0]
    db.update(uid,enabled=0 if u['enabled'] else 1)
   elif self.path=='/update/check':
    db.set('update_info',json.dumps(updater.check_update()))
   elif self.path=='/update/toggle':
    db.set('auto_update','1' if g('auto') else '0')
   elif self.path=='/update/apply':
    ok,log=updater.apply_update(getattr(db,'path',None))
    db.set('update_info',json.dumps({'update_available':False,'message':log[-200:]}))
   elif self.path=='/settings':
    db.set('domain',g('domain')); db.set('resolvers',g('resolvers','[]'))
   self._send('<meta http-equiv=refresh content="0;url=/">')
 return H
def serve_panel(db,server_pub,host,port,admin_password):
 import threading
 threading.Thread(target=updater.auto_update_loop,args=(db,getattr(db,'path',None)),daemon=True).start()
 admin_hash=hashlib.sha256(admin_password.encode()).hexdigest()
 ThreadingHTTPServer((host,port),make_handler(db,server_pub,admin_hash)).serve_forever()
