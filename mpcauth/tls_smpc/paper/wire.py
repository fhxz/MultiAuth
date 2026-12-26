"""Strict TLS 1.3/P-256/AES-128-GCM/SHA-256 experiment wire profile."""
import hashlib
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..handshake.codec import Reader
from ..key_exchange import validate_point
from .primitives import vector, handshake, nonce, record_header

HRR=bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')

def extension(kind,data):return kind.to_bytes(2,'big')+vector(data,2)

def extensions(data):
    r=Reader(data);out={}
    while r.remaining:
        kind=r.integer(2)
        if kind in out:raise ValueError('duplicate extension')
        out[kind]=r.vector(2,65535)
    return out

def client_hello(name,random,public):
    validate_point(public)
    if len(random)!=32:raise ValueError('invalid client random')
    ext=extension(0,vector(b'\0'+vector(name.encode('ascii'),2),2))
    ext+=extension(10,b'\x00\x02\x00\x17')+extension(13,b'\x00\x02\x08\x04')
    ext+=extension(43,b'\x02\x03\x04')+extension(51,vector(b'\x00\x17'+vector(public,2),2))
    return handshake(1,b'\x03\x03'+random+vector(random,1)+b'\x00\x02\x13\x01\x01\x00'+vector(ext,2))

def messages(raw):
    r=Reader(raw);out=[]
    while r.remaining:
        kind=r.integer(1);body=r.vector(3,65536)
        out.append((kind,body,handshake(kind,body)))
    return out

def server_hello(raw,session_id):
    rows=messages(raw)
    if len(rows)!=1 or rows[0][0]!=2:raise ValueError('expected one ServerHello')
    r=Reader(rows[0][1])
    if r.take(2)!=b'\x03\x03' or r.take(32)==HRR:raise ValueError('TLS13 required; HRR unsupported')
    if r.vector(1,32)!=session_id or r.take(3)!=b'\x13\x01\x00':raise ValueError('ServerHello selection mismatch')
    ext=extensions(r.vector(2,65535));r.finish()
    if set(ext)!={43,51} or ext[43]!=b'\x03\x04':raise ValueError('unsupported ServerHello extensions')
    key=Reader(ext[51])
    if key.integer(2)!=23:raise ValueError('P-256 required')
    public=key.vector(2,65,65);key.finish();validate_point(public)
    return public

def open_handshake_record(wire,key,iv,sequence):
    if wire[:3]!=b'\x17\x03\x03' or int.from_bytes(wire[3:5],'big')!=len(wire)-5:
        raise ValueError('invalid encrypted handshake record')
    inner=AESGCM(key).decrypt(nonce(iv,sequence),wire[5:],wire[:5]).rstrip(b'\0')
    if not inner or inner[-1]!=22:raise ValueError('expected encrypted handshake content')
    return inner[:-1]

def verify_server_flight(raw,transcript,verifier,server_name,finished_key):
    rows=messages(raw)
    if [r[0] for r in rows]!=[8,11,15,20]:raise ValueError('unexpected encrypted handshake sequence')
    r=Reader(rows[0][1]);ext=extensions(r.vector(2,65535));r.finish()
    if set(ext)-{0,10} or (0 in ext and ext[0]!=b''):raise ValueError('unsupported encrypted extensions')
    r=Reader(rows[1][1])
    if r.vector(1,255):raise ValueError('unexpected certificate request context')
    entries=Reader(r.vector(3,65536));r.finish();chain=[]
    while entries.remaining:
        chain.append(entries.vector(3,32768,1));extensions(entries.vector(2,65535))
    key=verifier.verify_chain(tuple(chain),server_name)
    signed=transcript+rows[0][2]+rows[1][2]
    r=Reader(rows[2][1])
    if r.integer(2)!=0x0804:raise ValueError('RSA-PSS-SHA256 required')
    signature=r.vector(2,1024,1);r.finish()
    key.verify(signature,b' '*64+b'TLS 1.3, server CertificateVerify\0'+hashlib.sha256(signed).digest(),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())
    signed+=rows[2][2]
    expected=hmac.digest(finished_key,hashlib.sha256(signed).digest(),'sha256')
    if not hmac.compare_digest(rows[3][1],expected):raise ValueError('server Finished mismatch')
    return signed+rows[3][2]

def seal_client_finished(verify_data,key,iv):
    inner=handshake(20,verify_data)+b'\x16';header=record_header(len(inner)+16)
    return header+AESGCM(key).encrypt(nonce(iv,0),inner,header)
