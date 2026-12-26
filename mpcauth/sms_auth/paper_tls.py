"""Finite SMS experiment adapter for the common TLS 1.3 implementation.

Separate control/EMP endpoints let the existing SMS challenge and verification
protocols run while the TLS connection remains open. No plaintext is recovered.
"""
from dataclasses import replace

from tls_smpc.contracts import LocalShare, ReadResult, WriteReceipt
from tls_smpc.native_transport import make_port_map
from tls_smpc.paper import PROFILE
from tls_smpc.paper.ecdhe import compile_sum
from tls_smpc.paper.session import PaperSession
from tls_smpc.paper.workload import chunks
from tls_smpc.metrics import measured
from .codec import request_template
from .delivery import delivery_session
from .experiment_worker import Worker
from test_services.receipt import compact_receipt


class PaperConnection:
    def __init__(self, session):
        self.session=session
        self.request=session.request
        self.sequence=0

    @property
    def state(self):
        return self.session.state

    def prepare_application_records(self, layout):
        records=[]
        for direction,size in layout:
            if direction not in ('client','server') or size<1:
                raise ValueError('invalid SMS record layout')
            records.extend(('send' if direction=='client' else 'receive',min(47,size-i))
                           for i in range(0,size,47))
        self.session.prepare_exchange(records)

    def write(self, request):
        request.validate_for(self.request,self.session.local.participant_id)
        if request.sequence!=self.sequence:raise ValueError('write sequence mismatch')
        self.sequence+=1
        value=b''.join(p.data if isinstance(p,LocalShare) else self.session._pub(p.data)
                       for p in request.parts)
        for part in chunks(value):self.session.write(part)
        return WriteReceipt(request.operation_id,len(value))

    def read(self, request):
        request.validate_for(self.request)
        if request.sequence!=self.sequence:raise ValueError('read sequence mismatch')
        self.sequence+=1
        if not self.session.records or self.session.records[0][0]!='receive':
            raise ValueError('no prepared receive record')
        size=self.session.records[0][1]
        if size>request.max_bytes:raise ValueError('read bound smaller than prepared record')
        return ReadResult(request.operation_id,self.session.local.participant_id,self.session.read(size))

    def close(self):self.session.close()
    def abort(self, reason):self.session.close()


class PaperWorker(Worker):
    def __init__(self,bundle,home):
        super().__init__(bundle,home)
        # Compilation/cache validation is explicitly outside timed initialization.
        self.paper_build=compile_sum(home,bundle.deployment.cluster.party_count)

    def initialize(self, request):
        result=super().initialize(request)
        original=delivery_session(self.bundle.deployment,request['username'],request['epoch'])
        cluster=replace(original.cluster,participants=tuple(
            replace(p,control_port=p.control_port+1000) for p in original.cluster.participants))
        target=replace(original.target,tls_profile=PROFILE)
        session=replace(original,cluster=cluster,target=target)
        # Fixed experimental channels, disjoint from the legacy business lanes.
        transport=make_port_map(cluster,25000)
        mascot=replace(self.bundle.mascot,cluster=cluster)
        size=len(request_template(target.server_name,'0'*64,compact=True)[0])
        reply=len(compact_receipt('0'*64))
        lanes=5+(size+46)//47+(reply+46)//47
        paper=PaperSession(session,self.bundle.local,transport,mascot,
            self.bundle.mascot_credentials_dir,self.spdz_home,self.paper_build,lanes=lanes)
        self.connection=PaperConnection(paper)
        measured('experiment.paper_init',paper.initialize)
        result.update(tls_backend='paper13',tls_lanes=lanes,request_bytes=size,reply_bytes=reply)
        return result

    def prepare_tls(self):
        measured('experiment.handshake_offline',self.connection.session.prepare_handshake)
        return dict(status='tls_prepared')

    def connect(self, username, round_id):
        paper=self.connection.session
        measured('experiment.tcp_connect',paper.connect_transport)
        measured('experiment.handshake_online',paper.handshake_online)
        return dict(status='tls_ready',session_id=paper.request.session_id)
