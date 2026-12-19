# Independent implementation of SPEC.md section 5.1 above X-Wing, for the KAT.
# python3 tests/vectors/cosign-frame-key.py tests/vectors/xwing-draft.json tests/vectors/cosign-frame-key.json
import hashlib, hmac, json, struct, sys

def rotl(v, c): return ((v << c) & 0xffffffff) | (v >> (32 - c))
def qr(s, a, b, c, d):
    s[a]=(s[a]+s[b])&0xffffffff; s[d]^=s[a]; s[d]=rotl(s[d],16)
    s[c]=(s[c]+s[d])&0xffffffff; s[b]^=s[c]; s[b]=rotl(s[b],12)
    s[a]=(s[a]+s[b])&0xffffffff; s[d]^=s[a]; s[d]=rotl(s[d],8)
    s[c]=(s[c]+s[d])&0xffffffff; s[b]^=s[c]; s[b]=rotl(s[b],7)
def block(key, counter, nonce):
    st=[0x61707865,0x3320646e,0x79622d32,0x6b206574]+list(struct.unpack('<8I',key))+[counter]+list(struct.unpack('<3I',nonce))
    w=st[:]
    for _ in range(10):
        qr(w,0,4,8,12);qr(w,1,5,9,13);qr(w,2,6,10,14);qr(w,3,7,11,15)
        qr(w,0,5,10,15);qr(w,1,6,11,12);qr(w,2,7,8,13);qr(w,3,4,9,14)
    return struct.pack('<16I',*[(a+b)&0xffffffff for a,b in zip(w,st)])
def chacha(key, counter, nonce, data):
    out=bytearray()
    for i in range(0,len(data),64):
        ks=block(key,counter+i//64,nonce)
        out+=bytes(x^y for x,y in zip(data[i:i+64],ks))
    return bytes(out)
def poly1305(key, msg):
    r=int.from_bytes(key[:16],'little')&0x0ffffffc0ffffffc0ffffffc0fffffff
    s=int.from_bytes(key[16:],'little'); p=(1<<130)-5; acc=0
    for i in range(0,len(msg),16):
        n=int.from_bytes(msg[i:i+16]+b'\x01','little'); acc=((acc+n)*r)%p
    return ((acc+s)&((1<<128)-1)).to_bytes(16,'little')
def pad16(b): return b'\x00'*((16-len(b)%16)%16)
def aead(key, nonce, pt, aad):
    otk=block(key,0,nonce)[:32]
    ct=chacha(key,1,nonce,pt)
    mac=aad+pad16(aad)+ct+pad16(ct)+struct.pack('<QQ',len(aad),len(ct))
    return ct+poly1305(otk,mac)
# RFC 8439, section 2.8.2.
k=bytes(range(0x80,0xa0)); n=bytes.fromhex('070000004041424344454647')
a=bytes.fromhex('50515253c0c1c2c3c4c5c6c7')
m=b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
assert aead(k,n,m,a)[-16:].hex()=='1ae10b594f09e26a7e902ecbd0600691'

def H(person, *parts):
    h=hashlib.blake2b(digest_size=32, person=person)
    for p in parts: h.update(p)
    return h.digest()
def hkdf(salt, ikm, info, n):
    prk=hmac.new(salt, ikm, hashlib.sha256).digest()
    out=b''; t=b''; i=1
    while len(out)<n:
        t=hmac.new(prk, t+info+bytes([i]), hashlib.sha256).digest(); out+=t; i+=1
    return out[:n]

vec=json.load(open(sys.argv[1]))['vectors'][0]
pk=bytes.fromhex(vec['pk']); ct=bytes.fromhex(vec['ct']); ss=bytes.fromhex(vec['ss'])
assert len(pk)==1216 and len(ct)==1120
recipient=bytes(range(32)); network=1
plaintext=b'ZCSG\x03 known-answer plaintext for the frame-key layer of SPEC.md section 5.1'
kh=H(b'ZCosignKemKey__3', pk)
salt=H(b'ZCosignKemBind_3', ct)
bound=b'ZCSE'+bytes([3,network])+recipient+kh
info=b'zunker-cosign/v3/frame-key'+bound
okm=hkdf(salt, ss, info, 44)
prefix=b'ZCSE\x03'+ct
sealed=prefix+aead(okm[:32], okm[32:], plaintext, prefix)
json.dump({
 "comment": "SPEC.md section 5.1 above X-Wing, computed by an independent Python implementation. ss, ct and kem_key are the first vector of tests/vectors/xwing-draft.json.",
 "kem_key": pk.hex(), "ct": ct.hex(), "ss": ss.hex(), "network": network,
 "recipient": recipient.hex(), "plaintext": plaintext.hex(),
 "kem_key_hash": kh.hex(), "salt": salt.hex(), "info": info.hex(), "okm": okm.hex(),
 "sealed": sealed.hex()}, open(sys.argv[2],'w'), indent=2)
print("ok")
