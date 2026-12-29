#!/usr/bin/env python3
"""Add TIREXNET DNS engine + tirexnet:// import to the TIREXNET app repo.
Run inside a checkout of humaninindia99-bot/TIREXNET (Android app/ + windows/).
Copies engine files, registers config scheme in AndroidManifest + Windows README hook,
and prints where to wire the connect button (engine exposes startSocks(port))."""
import os, shutil, sys
root=sys.argv[1] if len(sys.argv)>1 else '.'
here=os.path.join(os.path.dirname(__file__),'..')
# Android: find kotlin package dir
kt_src=os.path.join(here,'android','TirexNetDnsEngine.kt')
placed=[]
for dirpath,_,files in os.walk(os.path.join(root,'app','src','main','java')):
    if any(f.endswith('.kt') for f in files):
        dst=os.path.join(dirpath,'TirexNetDnsEngine.kt'); shutil.copy(kt_src,dst); placed.append(dst); break
manifest=os.path.join(root,'app','src','main','AndroidManifest.xml')
if os.path.exists(manifest):
    s=open(manifest).read()
    if 'tirexnet' not in s:
        s=s.replace('</activity>', '''<intent-filter><action android:name="android.intent.action.VIEW"/>
<category android:name="android.intent.category.DEFAULT"/><category android:name="android.intent.category.BROWSABLE"/>
<data android:scheme="tirexnet"/></intent-filter></activity>''',1)
        open(manifest,'w').write(s); placed.append(manifest+' (scheme tirexnet://)')
# Windows
cs_src=os.path.join(here,'windows','TirexNetDnsEngine.cs')
win=os.path.join(root,'windows')
if os.path.isdir(win):
    dst=os.path.join(win,'src','TIREXNET.Core','Engines','TirexNetDnsEngine.cs') if os.path.isdir(os.path.join(win,'src','TIREXNET.Core','Engines')) else os.path.join(win,'TirexNetDnsEngine.cs'); shutil.copy(cs_src,dst); placed.append(dst)
print('placed:'); [print(' -',p) for p in placed]
print('Wire: when imported config starts with tirexnet:// -> TirexNetDnsEngine(config).startSocks(1080),')
print('then point existing VPN/proxy core at SOCKS5 127.0.0.1:1080 (same as other DNS engines).')

# Register in ConfigDetector if present (Android) / EngineCatalog (Windows)
for dirpath,_,files in os.walk(root):
    for f in files:
        if f in ('ConfigDetector.kt','EngineCatalog.cs','ProfileParser.kt','ProfileParser.cs'):
            fp=os.path.join(dirpath,f); txt=open(fp,encoding='utf-8',errors='ignore').read()
            if 'tirexnet://' not in txt:
                open(fp,'a',encoding='utf-8').write("\n// TIREXNET DNS: configs starting with tirexnet:// -> TirexNetDnsEngine (SOCKS5 127.0.0.1:1080)\n")
                placed.append(fp+' (tirexnet:// hook note)')
