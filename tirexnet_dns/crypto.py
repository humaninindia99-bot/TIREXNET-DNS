"""Pure-stdlib crypto: X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (RFC 8439/7748)."""
import hashlib, hmac, os, struct
P=2**255-19; A24=121665
def _clamp(k):
 b=bytearray(k); b[0]&=248; b[31]&=127; b[31]|=64; return int.from_bytes(b,'little')
def x25519(priv,pub):
 n=_clamp(priv); u=int.from_bytes(pub,'little')&(2**255-1)
 x1,x2,z2,x3,z3,swap=u,1,0,u,1,0
 for t in range(254,-1,-1):
  kt=(n>>t)&1; swap^=kt
  if swap: x2,x3=x3,x2; z2,z3=z3,z2
  swap=kt
  a=(x2+z2)%P; aa=a*a%P; b=(x2-z2)%P; bb=b*b%P; e=(aa-bb)%P
  c=(x3+z3)%P; d=(x3-z3)%P; da=d*a%P; cb=c*b%P
  x3=(da+cb)**2%P; z3=x1*(da-cb)**2%P; x2=aa*bb%P; z2=e*(aa+A24*e)%P
 if swap: x2,x3=x3,x2; z2,z3=z3,z2
 return (x2*pow(z2,P-2,P)%P).to_bytes(32,'little')
def keypair():
 priv=os.urandom(32); return priv,x25519(priv,(9).to_bytes(32,'little'))
def hkdf(ikm,salt=b'tirexnet-dns-v1',info=b'session',n=64):
 prk=hmac.new(salt,ikm,hashlib.sha256).digest(); out=b''; t=b''
 for i in range(1,(n+31)//32+1):
  t=hmac.new(prk,t+info+bytes([i]),hashlib.sha256).digest(); out+=t
 return out[:n]
def _rot(v,c): return ((v<<c)|(v>>(32-c)))&0xffffffff
def _qr(x,a,b,c,d):
 x[a]=(x[a]+x[b])&0xffffffff; x[d]=_rot(x[d]^x[a],16)
 x[c]=(x[c]+x[d])&0xffffffff; x[b]=_rot(x[b]^x[c],12)
 x[a]=(x[a]+x[b])&0xffffffff; x[d]=_rot(x[d]^x[a],8)
 x[c]=(x[c]+x[d])&0xffffffff; x[b]=_rot(x[b]^x[c],7)
def _chacha_block(key,nonce,counter):
 const=b'expand 32-byte k'
 st=list(struct.unpack('<4I',const)+struct.unpack('<8I',key)+(counter,)+struct.unpack('<3I',nonce))
 w=st[:]
 for _ in range(10):
  _qr(w,0,4,8,12);_qr(w,1,5,9,13);_qr(w,2,6,10,14);_qr(w,3,7,11,15)
  _qr(w,0,5,10,15);_qr(w,1,6,11,12);_qr(w,2,7,8,13);_qr(w,3,4,9,14)
 return struct.pack('<16I',*[ (a+b)&0xffffffff for a,b in zip(w,st)])
def _chacha(key,nonce,data,counter=1):
 out=bytearray()
 for i in range(0,len(data),64):
  ks=_chacha_block(key,nonce,counter); counter+=1
  out+=bytes(a^b for a,b in zip(data[i:i+64],ks))
 return bytes(out)
def _poly1305(msg,key):
 r=int.from_bytes(key[:16],'little')&0x0ffffffc0ffffffc0ffffffc0fffffff
 s=int.from_bytes(key[16:],'little'); acc=0; p=(1<<130)-5
 for i in range(0,len(msg),16):
  blk=msg[i:i+16]; acc=((acc+int.from_bytes(blk,'little')+(1<<(8*len(blk))))*r)%p
 return ((acc+s)&((1<<128)-1)).to_bytes(16,'little')
def _pad(x): return b'' if len(x)%16==0 else b'\0'*(16-len(x)%16)
def seal(key,nonce,plain,aad=b''):
 otk=_chacha_block(key,nonce,0)[:32]; ct=_chacha(key,nonce,plain)
 mac_data=aad+_pad(aad)+ct+_pad(ct)+struct.pack('<QQ',len(aad),len(ct))
 return ct+_poly1305(mac_data,otk)
def open_(key,nonce,data,aad=b''):
 if len(data)<16: raise ValueError('short')
 ct,tag=data[:-16],data[-16:]; otk=_chacha_block(key,nonce,0)[:32]
 mac_data=aad+_pad(aad)+ct+_pad(ct)+struct.pack('<QQ',len(aad),len(ct))
 if not hmac.compare_digest(tag,_poly1305(mac_data,otk)): raise ValueError('auth')
 return _chacha(key,nonce,ct)
