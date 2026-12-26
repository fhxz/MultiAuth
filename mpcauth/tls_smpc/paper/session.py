"""Single experimental TLS13 connection with explicit offline/online boundaries.

The experiment supplies the expected encrypted server flight layout. Confirm
the complete flight before opening handshake materials. Application keys and
cached AES/GCM state stay local shares.
"""
import hashlib
import secrets
import socket
import threading
from collections import deque

from ..config import digest
from ..contracts import LocalShare
from ..coordination.protocol import Deadline, recv_exact, contribution_commitment
from ..coordination.transport import ControlMesh
from ..crypto import CryptoRequest, HMAC_SHA256
from ..handshake.verification import ServerVerifier
from ..preprocessing import PreparedCrypto
from ..runtime import NativeRuntime
from ..metrics import measured
from . import PROFILE
from .ec import fresh_scalar, multiply, public_sum
from .ecdhe import PreparedSum
from .primitives import xor, public_share, nonce, record_header, ghash_share
from . import wire

DEFAULT_ENCRYPTED_SERVER_RECORDS = 4

class PaperSession:
    def __init__(self,request,local,transport,mascot,credentials,home,build,lanes=12,
                 *, encrypted_server_records=DEFAULT_ENCRYPTED_SERVER_RECORDS):
        if request.target.tls_profile!=PROFILE:raise ValueError('paper TLS13 profile required')
        if type(encrypted_server_records) is not int or encrypted_server_records < 1:
            raise ValueError('expected a positive encrypted server record count')
        self.request,self.local,self.transport=request,local,transport
        self.index=request.cluster.participant(local.participant_id).index
        self.is_relay=local.participant_id==request.cluster.relay_id
        self.deadline=Deadline(request.timeout_seconds)
        self.mesh=ControlMesh(request,local,self.deadline)
        self.runtime=None;self.socket=None;self.sum=None
        self.home,self.build,self.mascot,self.credentials=home,build,mascot,credentials
        self.lanes=lanes;self.handles=[];self.records=deque();self.sequence=0;self.wire_seq=0
        self.encrypted_server_records=encrypted_server_records
        self.state='NEW';self.keys=None;self.scalar=None
        self._close_lock=threading.Lock();self._closed=False
        self.verifier=ServerVerifier.from_file(local.gateway_ca_file)

    def initialize(self):
        self.mesh.open()
        self.mesh.agree('configuration',dict(session=self.request.to_dict(),profile=PROFILE,
            trust=self.verifier.trust_digest,encrypted_server_records=self.encrypted_server_records,
            handshake_schedule='hello-then-encrypted-flight/v1',lanes=self.lanes))
        self.runtime=NativeRuntime(self.request,self.local,self.transport,lanes=self.lanes)
        self.sum=PreparedSum(self.request,self.local,self.mascot,self.credentials,self.home,self.build)
        self.state='INITIALIZED'

    def _op(self,sequence,algorithm,key,data,size):
        return CryptoRequest(self.request.session_id,self.local.participant_id,sequence,algorithm,
            LocalShare('paper-key',key),LocalShare('paper-data',data),output_bytes=size)

    def _prepare(self,algorithm,kb,db,size):
        op=self._op(self.sequence,algorithm,bytes(kb),bytes(db),size);self.sequence+=1
        handle=measured('paper.prepare.'+algorithm.replace('-','_'),
            self.runtime.prepare,PreparedCrypto,self.request,self.local,self.transport,op,3600)
        self.handles.append(handle)
        return handle,op

    def _consume(self,item,key,data):
        handle,template=item
        op=self._op(template.sequence,template.algorithm,key,data,template.output_bytes)
        return measured('paper.consume.'+template.algorithm.replace('-','_'),handle.consume,op).share

    def _exchange_public(self,purpose,value):
        rows=self.mesh.exchange('paper-public',dict(purpose=purpose,value=value.hex()))
        if any(r['purpose']!=purpose for r in rows.values()):raise ValueError('public output phase mismatch')
        self.mesh.agree('tls-public-output',rows)
        return [bytes.fromhex(rows[p.id]['value']) for p in self.request.cluster.participants]

    def _open(self,purpose,share):return xor(*self._exchange_public(purpose,share))
    def _pub(self,value):return public_share(value,self.index)

    def prepare_handshake(self):
        if self.state!='INITIALIZED':raise ValueError('handshake already prepared')
        self.scalar=fresh_scalar()
        point=multiply(self.scalar);salt=secrets.token_hex(32)
        commitment=digest(dict(point=point.hex(),salt=salt,session=self.request.session_id))
        commits=self.mesh.exchange('commit',dict(value=commitment))
        self.mesh.agree('tls-operation',dict(operation='ephemeral-commitments',values=commits))
        reveals=self._exchange_public('ephemeral-opening',point+bytes.fromhex(salt))
        for peer,row in zip(self.request.cluster.participants,reveals):
            if commits[peer.id]['value']!=digest(dict(point=row[:65].hex(),salt=row[65:].hex(),session=self.request.session_id)):
                raise ValueError('ephemeral point commitment mismatch')
        contributions=[row[:65] for row in reveals]
        self.public=public_sum(contributions)
        contribution=secrets.token_hex(32)
        commits=self.mesh.exchange('commit',dict(value=contribution_commitment(self.request.session_id,self.local.participant_id,contribution)))
        reveals=self.mesh.exchange('reveal',dict(value=contribution))
        for peer,row in reveals.items():
            if commits[peer]['value']!=contribution_commitment(self.request.session_id,peer,row['value']):raise ValueError('random commitment mismatch')
        self.random=bytes.fromhex(digest(reveals))
        self.sum.prepare()
        self.hs=self._prepare('paper-tls13-handshake',32,32,152)
        self.app=self._prepare('paper-tls13-application',32,32,56)
        self.finished=self._prepare(HMAC_SHA256,32,32,32)
        self.client_cache=self._prepare('paper-aes-precompute',16,1,256)
        self.server_cache=self._prepare('paper-aes-precompute',16,1,256)
        self.state='HANDSHAKE_PREPARED'

    def connect_transport(self):
        """TCP and optional plaintext SMTP STARTTLS, measured separately."""
        if self.state!='HANDSHAKE_PREPARED':raise ValueError('offline handshake materials required')
        if self.is_relay:
            target=self.request.target
            self.socket=socket.create_connection((target.host,target.port),self.deadline.remaining())
            self.socket.settimeout(self.deadline.remaining())
            if target.connection_mode=='smtp_starttls':
                def reply(expected):
                    data=b''
                    while not data.endswith(b'\r\n'):
                        data+=recv_exact(self.socket,1,self.deadline)
                        if len(data)>1024:raise ValueError('SMTP greeting too long')
                    if not data.startswith(expected+b' '):raise ValueError('unexpected SMTP greeting')
                reply(b'220');self.socket.sendall(b'EHLO experiment\r\n');reply(b'250')
                self.socket.sendall(b'STARTTLS\r\n');reply(b'220')
        self.mesh.agree('tls-operation',dict(operation='tcp-starttls-ready'))
        self.state='CONNECTED'

    def _send(self,record):
        self.mesh.agree('tls-wire',dict(number=self.wire_seq,direction='send',wire=record.hex()))
        if self.is_relay:self.socket.sendall(record)
        self.wire_seq+=1

    def _receive_record(self):
        if self.is_relay:
            header=recv_exact(self.socket,5,self.deadline);size=int.from_bytes(header[3:5],'big')
            if size>16640 or not size:raise ValueError('invalid TLS record length')
            record=header+recv_exact(self.socket,size,self.deadline)
            self.mesh.broadcast('tls-record',dict(number=self.wire_seq,data=record.hex()))
        else:
            _,row=self.mesh.receive(self.request.cluster.relay_id,{'tls-record'})
            if row['number']!=self.wire_seq:raise ValueError('record sequence mismatch')
            record=bytes.fromhex(row['data'])
        self.wire_seq+=1
        return record

    def _receive(self):
        number = self.wire_seq
        record = self._receive_record()
        self.mesh.agree('tls-wire', dict(number=number, direction='receive', wire=record.hex()))
        return record

    def _receive_server_flight(self, hello_binding):
        number = self.wire_seq
        records, encrypted = [], []
        saw_ccs = False
        while len(encrypted) < self.encrypted_server_records:
            record = self._receive_record()
            records.append(record.hex())
            if record == b'\x14\x03\x03\x00\x01\x01' and not saw_ccs:
                saw_ccs = True
                continue
            if (record[:3] != b'\x17\x03\x03' or len(record) < 22 or
                    int.from_bytes(record[3:5], 'big') != len(record) - 5):
                raise ValueError('unexpected server handshake record')
            encrypted.append(record)
        self.mesh.agree('server-flight', dict(hello_binding=hello_binding,
            number=number, direction='receive', records=records))
        return encrypted

    def handshake_online(self):
        if self.state!='CONNECTED':raise ValueError('transport not connected')
        self.state='HANDSHAKING'
        hello=wire.client_hello(self.request.target.server_name,self.random,self.public)
        self._send(b'\x16\x03\x03'+len(hello).to_bytes(2,'big')+hello)
        record=self._receive()
        if record[:3]!=b'\x16\x03\x03':raise ValueError('expected ServerHello record')
        peer=wire.server_hello(record[5:],self.random);transcript=hello+record[5:]
        # _send and _receive already confirm these exact Hello records.
        binding=digest(dict(session_id=self.request.session_id,transcript=transcript.hex()))
        local_point=multiply(self.scalar,peer);self.scalar=None
        premaster=self.sum.consume(local_point,binding)
        hs=self._consume(self.hs,premaster,self._pub(hashlib.sha256(transcript).digest()))
        # Only this agreement authorizes opening the handshake materials.
        encrypted=self._receive_server_flight(binding)
        # master[0:32], c key/IV[32:60], s key/IV[60:88], c finished[88:120], s finished[120:152]
        public=self._open('handshake-material',hs[32:88]+hs[120:152])
        ck,ci,sk,si,sf=public[:16],public[16:28],public[28:44],public[44:56],public[56:]
        clear=b''.join(wire.open_handshake_record(r,sk,si,i) for i,r in enumerate(encrypted))
        transcript=wire.verify_server_flight(clear,transcript,self.verifier,self.request.target.server_name,sf)
        th=hashlib.sha256(transcript).digest()
        self.mesh.agree('tls-finished',dict(transcript=th.hex(),verified=True))
        verify=self._open('client-finished',self._consume(self.finished,hs[88:120],self._pub(th)))
        self._send(wire.seal_client_finished(verify,ck,ci))
        app=self._consume(self.app,hs[:32],self._pub(th))
        ivs=self._open('application-ivs',app[16:28]+app[44:56])
        self.ivs=(ivs[:12],ivs[12:]);self.counters=[0,0]
        self.keys=(self._consume(self.client_cache,app[:16],b'\0'),self._consume(self.server_cache,app[28:44],b'\0'))
        self.mesh.agree('tls-open',dict(session=self.request.session_id))
        self.state='OPEN'

    def prepare_exchange(self,layout):
        if self.state not in ('HANDSHAKE_PREPARED','OPEN') or self.records:
            raise ValueError('invalid exchange preparation state')
        if not 1<=len(layout)<=self.lanes or any(d not in ('send','receive') or type(n) is not int or not 1<=n<=47 for d,n in layout):
            raise ValueError('fixed L=5 layout required')
        self.mesh.agree('tls-operation',dict(layout=layout))
        for direction,size in layout:
            # Include the TLSInnerPlaintext content-type byte.
            n=size+1;algorithm='paper-aes-seal' if direction=='send' else 'paper-aes-open'
            prepared=self._prepare(algorithm,176,12+n+(32 if direction=='receive' else 0),n+16)
            self.records.append((direction,size,prepared))

    def _next(self,direction,size):
        if self.state!='OPEN' or not self.records:raise ValueError('no prepared record; live fallback forbidden')
        d,n,item=self.records.popleft()
        if (d,n)!=(direction,size):raise ValueError('record layout mismatch')
        return item

    def write(self,share):
        item=self._next('send',len(share));material=self.keys[0]
        iv=nonce(self.ivs[0],self.counters[0]);self.counters[0]+=1
        result=self._consume(item,material[:176],self._pub(iv)+share+self._pub(b'\x17'))
        ciphertext=self._open('ciphertext',result[:-16]);header=record_header(len(ciphertext)+16)
        tag=self._open('tag',xor(result[-16:],ghash_share(material[176:],header,ciphertext)))
        self._send(header+ciphertext+tag)

    def read(self,size):
        item=self._next('receive',size);material=self.keys[1]
        record=self._receive();header=record_header(size+1+16)
        if record[:5]!=header or len(record)!=len(header)+size+17:raise ValueError('unexpected application record layout')
        ciphertext,tag=record[5:-16],record[-16:]
        iv=nonce(self.ivs[1],self.counters[1]);self.counters[1]+=1
        gh=ghash_share(material[176:],header,ciphertext)
        value=self._consume(item,material[:176],self._pub(iv+ciphertext)+gh+self._pub(tag))
        if self._open('tag-valid',value[:16])!=bytes(15)+b'\x01':raise ValueError('GCM authentication failed')
        if self._open('content-type',value[-1:])!=b'\x17':raise ValueError('unexpected TLSInnerPlaintext type')
        return value[16:-1]

    def close(self):
        with self._close_lock:
            if self._closed:return
            self._closed=True
        self.state='CLOSED';self.scalar=None;self.keys=None
        for handle in self.handles:handle.close()
        if self.sum is not None:self.sum.close()
        if self.runtime is not None:self.runtime.close()
        if self.socket is not None:self.socket.close()
        self.mesh.close()
