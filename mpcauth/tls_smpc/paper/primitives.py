"""Public encodings and linear operations; never reconstruct application keys."""
import hashlib
import hmac

def xor(*values):
    if not values or any(len(v)!=len(values[0]) for v in values):raise ValueError("XOR length mismatch")
    out=bytearray(values[0])
    for value in values[1:]:
        for i,b in enumerate(value):out[i]^=b
    return bytes(out)

def public_share(value,index):
    return value if index==1 else bytes(len(value))

def vector(value,width):
    return len(value).to_bytes(width,"big")+value

def handshake(kind,body):
    return bytes([kind])+vector(body,3)

def label(name,context,size):
    return size.to_bytes(2,"big")+vector(b"tls13 "+name,1)+vector(context,1)

def hkdf_expand(secret,name,context,size):
    """Cleartext helper ONLY for public handshake test/reference material."""
    if not 1<=size<=32:raise ValueError("one HKDF block required")
    return hmac.digest(secret,label(name,context,size)+b"\x01","sha256")[:size]

def multiply_gf(x,y):
    x=int.from_bytes(x,"big");v=int.from_bytes(y,"big");z=0
    for i in range(128):
        z^=v*((x>>(127-i))&1)
        v=(v>>1)^((v&1)*0xe1000000000000000000000000000000)
    return z.to_bytes(16,"big")

def ghash_share(powers,aad,ciphertext):
    blocks=[(v+b"\0"*((-len(v))%16))[i:i+16] for v in (aad,ciphertext) for i in range(0,len(v),16)]
    blocks.append((8*len(aad)).to_bytes(8,"big")+(8*len(ciphertext)).to_bytes(8,"big"))
    if len(powers)!=80 or len(blocks)>5:raise ValueError("GCM L=5 capacity exceeded")
    return xor(*(multiply_gf(v,powers[16*(len(blocks)-i-1):16*(len(blocks)-i)]) for i,v in enumerate(blocks)))

def nonce(iv,sequence):
    if len(iv)!=12 or type(sequence) is not int or not 0<=sequence<2**64:raise ValueError("invalid nonce sequence")
    return xor(iv,b"\0"*4+sequence.to_bytes(8,"big"))

def record_header(size):
    if not 17<=size<=16640:raise ValueError("invalid TLS13 ciphertext size")
    return b"\x17\x03\x03"+size.to_bytes(2,"big")
