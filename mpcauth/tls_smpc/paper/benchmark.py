"""Actual offline/online TLS13 and fixed SMTP experiment; no authentication service."""
import argparse
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import socket
import signal
import subprocess
import sys
import ssl
import statistics
import tempfile
import threading
import time

from test_services.certificates import generate
from ..config import local_cluster
from ..contracts import Target
from ..coordination.demo import prepare
from ..native_transport import make_port_map
from ..key_exchange_backend import sha256_file
from ..native_backend import default_binary,write_new_json
from . import PROFILE
from .ecdhe import default_home,compile_sum
from .primitives import xor
from .session import DEFAULT_ENCRYPTED_SERVER_RECORDS
from .workload import BODY,WORKLOADS,chunks,record_layout

def source_fingerprints():
    root=Path(__file__).resolve().parents[2]
    paths=list((root/'tls_smpc/paper').glob('*.py'))
    paths+=list((root/'tls_smpc/native/crypto').rglob('*.cpp'))
    paths+=list((root/'tls_smpc/native/crypto').rglob('*.h'))
    paths+=[root/'tls_smpc/native/crypto/key_exchange/p256_sum.mpc',
            root/'emp-agmpc/emp-agmpc/mpc.h',root/'tls_smpc/native/smoke_test.cpp',
            root/'tls_smpc/native/metrics.h',root/'tls_smpc/runtime.py',
            root/'tls_smpc/coordination/transport.py',root/'tls_smpc/native_backend.py',
            root/'tls_smpc/preprocessing.py',root/'tls_smpc/metrics.py']
    return {str(path.relative_to(root)):sha256_file(path) for path in sorted(paths)}

class SMTPPeer:
    def __init__(self,root,timeout,transaction=WORKLOADS['mail']):
        self.socket=socket.socket();self.socket.bind(('127.0.0.1',0));self.socket.listen(1);self.socket.settimeout(timeout)
        self.port=self.socket.getsockname()[1];self.timeout=timeout;self.error=None;self.result={};self.connection=None
        self.transaction = transaction
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version=self.context.maximum_version=ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(root/'server.pem',root/'server.key');self.context.num_tickets=0
        self.thread=threading.Thread(target=self.run,daemon=True)

    @staticmethod
    def exact(connection,size):
        result=b''
        while len(result)<size:
            data=connection.recv(size-len(result))
            if not data:raise ValueError('unexpected SMTP EOF')
            result+=data
        return result

    def run(self):
        try:
            connection,_=self.socket.accept();connection.settimeout(self.timeout);self.connection=connection
            connection.sendall(b'220 experiment\r\n')
            if self.exact(connection,17)!=b'EHLO experiment\r\n':raise ValueError('expected EHLO')
            connection.sendall(b'250 STARTTLS\r\n')
            if self.exact(connection,10)!=b'STARTTLS\r\n':raise ValueError('expected STARTTLS')
            connection.sendall(b'220 Ready\r\n')
            with self.context.wrap_socket(connection,server_side=True) as secured:
                self.connection=secured
                for request,reply in self.transaction:
                    if self.exact(secured,len(request))!=request:raise ValueError('SMTP request/payload mismatch')
                    secured.sendall(reply)
                self.result=dict(verified=True,send_bytes=sum(len(request) for request,_ in self.transaction),
                    body_bytes=len(BODY) if self.transaction == WORKLOADS['mail'] else 0,
                    reply_bytes=sum(len(reply) for _,reply in self.transaction),
                    version=secured.version(),cipher=secured.cipher()[0])
                # Wait for experiment teardown; no session tickets, QUIT or close_notify
                # workload is silently added to the application measurement.
                secured.recv(1)
        except BaseException as exc:self.error=type(exc).__name__+': '+str(exc)
        finally:self.socket.close()

    def close(self):
        if self.connection is not None:
            try:self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass
            self.connection.close()
        self.socket.close();self.thread.join(timeout=5)

def trial(count,home,build,timeout=1800,*,workload='mail'):
    transaction = WORKLOADS[workload]
    layout = record_layout(transaction)
    with tempfile.TemporaryDirectory(prefix='paper-tls13-') as d:
        root=Path(d);cert=root/'cert';generate(cert)
        peer=SMTPPeer(cert,timeout,transaction)
        # Fixed experiment ports below the ephemeral range, avoiding benchmark
        # listeners colliding with automatically allocated outgoing ports.
        cluster=local_cluster(count,22000);emp=make_port_map(cluster,25000)
        target=Target('127.0.0.1',peer.port,'sms-gateway.example.test','smtp_starttls',PROFILE)
        request,mascot=prepare(root/'nodes',cluster,target,cert/'ca.pem',timeout)
        # The test driver knows the fixed fixture. Each worker receives only its
        # random XOR share, just as it would receive a share from an application.
        payload_shares=[[] for _ in cluster.participants]
        for message,_ in transaction:
            for part in chunks(message):
                shares=[secrets.token_bytes(len(part)) for _ in range(count-1)]
                shares.append(xor(part,*shares))
                for row,share in zip(payload_shares,shares):row.append(share.hex())
        processes=[];logs=[]
        peer.thread.start()
        try:
            for participant in cluster.participants:
                directory=root/'nodes'/participant.id
                write_new_json(directory/'emp-transport.json',emp.to_dict())
                write_new_json(directory/'test-input-shares.json',payload_shares[participant.index-1])
                (directory/'test-input-shares.json').chmod(0o600)
                log=(directory/'worker.log').open('w');logs.append(log)
                process=subprocess.Popen([sys.executable,'-m','tls_smpc.paper.node',
                    '--directory',str(directory),'--home',str(Path(home).resolve()),'--build',str(Path(build).resolve()),
                    '--result',str(directory/'result.json'),
                    '--encrypted-server-records',str(DEFAULT_ENCRYPTED_SERVER_RECORDS),'--workload',workload],
                    stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                processes.append(process)
            deadline=time.monotonic()+timeout
            while any(p.poll() is None for p in processes):
                failed=next((i for i,p in enumerate(processes) if p.poll() not in (None,0)),None)
                if failed is not None:
                    text=(root/'nodes'/cluster.participants[failed].id/'worker.log').read_text()
                    raise RuntimeError('participant failed: '+text[-5000:])
                if time.monotonic()>deadline:raise TimeoutError('paper experiment timed out')
                time.sleep(0.1)
            nodes=[];replies=[]
            for participant,process in zip(cluster.participants,processes):
                directory=root/'nodes'/participant.id
                if process.returncode:raise RuntimeError((directory/'worker.log').read_text()[-5000:])
                node=json.loads((directory/'result.json').read_text())
                replies.append([bytes.fromhex(v) for v in node.pop('test_only_ack_shares')]);nodes.append(node)
                if participant.index==1:print((directory/'worker.log').read_text(),end='',flush=True)
            peer.thread.join(timeout=5)
            if peer.error or not peer.result:raise RuntimeError('SMTP peer failed: '+str(peer.error))
            for i,(_,expected) in enumerate(transaction):
                if xor(*(reply[i] for reply in replies))!=expected:raise ValueError('SMTP decrypted reply mismatch')
            circuits=nodes[0]['record_circuits']
            if (any(node['record_circuits']!=circuits for node in nodes)
                    or [(c['direction'],c['application_bytes']) for c in circuits]!=list(layout)):
                raise ValueError('SMTP record circuit layouts differ')
            application_records={}
            for direction in ('send','receive'):
                records=[c for c in circuits if c['direction']==direction]
                size=sum(c['application_bytes'] for c in records)
                application_records[direction]=dict(records=len(records),application_bytes=size,
                    tls_record_bytes=size+22*len(records),and_gates=sum(c['and_count'] for c in records),
                    total_gates=sum(c['gate_count'] for c in records))
            return dict(N=count,nodes=nodes,peer=peer.result,reply_verified=True,
                application_records=application_records,
                wall_seconds={name:max(node['phases'][name]['wall_seconds'] for node in nodes) for name in nodes[0]['phases']},
                elapsed_seconds={name:max(node['elapsed_seconds'][name] for node in nodes) for name in nodes[0]['elapsed_seconds']})
        finally:
            for process in processes:
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    try:process.wait(timeout=10)
                    except subprocess.TimeoutExpired:process.kill();process.wait()
            peer.close()
            for log in logs:log.close()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parties',type=int,nargs='+',choices=(2,3,4,5),default=[3])
    p.add_argument('--repeats',type=int,default=1);p.add_argument('--warmups',type=int,default=0)
    p.add_argument('--home',type=Path,default=default_home());p.add_argument('--output',type=Path,required=True)
    p.add_argument('--diagnostic',action='store_true',help='enable inner timing barriers and durable per-job files')
    p.add_argument('--mascot-batch',type=int,default=1024)
    p.add_argument('--mascot-syscalls',action='store_true',help='record strace wall-clock syscall summaries (diagnostic only)')
    p.add_argument('--workload',choices=WORKLOADS,default='mail')
    args=p.parse_args(argv)
    if args.output.exists() or args.repeats<1 or args.warmups<0:p.error('new output file and valid trial counts required')
    os.environ['TLS_SMPC_METRICS']='1';args.output.parent.mkdir(parents=True,exist_ok=True)
    if not 64<=args.mascot_batch<=1048576:p.error('invalid MASCOT batch')
    if args.mascot_syscalls and shutil.which('strace') is None:p.error('MASCOT syscall diagnostics require strace')
    os.environ['TLS_SMPC_DIAGNOSTIC_BARRIERS']='1' if args.diagnostic else '0'
    os.environ['TLS_SMPC_EXPERIMENT_NO_FSYNC']='0' if args.diagnostic else '1'
    os.environ['TLS_SMPC_MASCOT_BATCH']=str(args.mascot_batch)
    os.environ['TLS_SMPC_MASCOT_SYSCALLS']='1' if args.mascot_syscalls else '0'
    transaction=WORKLOADS[args.workload]
    report=dict(schema='paper-tls13-benchmark/v1',environment=dict(platform=platform.platform(),cpu_count=os.cpu_count(),
        network='single-host loopback; no shaping',orchestration='independent participant processes',openssl=ssl.OPENSSL_VERSION),
        protocol=dict(profile=PROFILE,SMTP=True,workload=args.workload,body_bytes=len(BODY) if args.workload=='mail' else 0,
            send_bytes=sum(len(request) for request,_ in transaction),reply_bytes=sum(len(reply) for _,reply in transaction),L=5,
            layout=record_layout(transaction),encrypted_handshake_records=DEFAULT_ENCRYPTED_SERVER_RECORDS,dkim=False,
            author_transcript_identical=False,statistical_security_bits=40),
        diagnostic=args.diagnostic,mascot_batch=args.mascot_batch,mascot_syscalls=args.mascot_syscalls,
        data_prepared_before_connection=True,warmup_count=args.warmups,trials=[],warmups=[],failures=[],summary=[],builds={},
        source_sha256=source_fingerprints())
    def save():
        tmp=args.output.with_suffix('.json.tmp');tmp.write_text(json.dumps(report,indent=2)+'\n');tmp.replace(args.output)
    for count in args.parties:
        build=compile_sum(args.home,count)
        report['builds'][str(count)]=json.loads((build/'build.json').read_text())
        report['builds'][str(count)]['native_sha256']=sha256_file(default_binary(count))
        report['builds'][str(count)]['libspdz_sha256']=sha256_file(args.home/'libSPDZ.so')
        save()
        for iteration in range(args.warmups+args.repeats):
            warmup=iteration<args.warmups
            try:row=trial(count,args.home,build,workload=args.workload)
            except BaseException as exc:
                report['failures'].append(dict(N=count,iteration=iteration,warmup=warmup,type=type(exc).__name__,message=str(exc)))
                save();raise
            row['iteration']=iteration
            row['binary_sha256']=sha256_file(default_binary(count))
            report['warmups' if warmup else 'trials'].append(row)
            report['summary']=[]
            for n in args.parties:
                rows=[r for r in report['trials'] if r['N']==n]
                if not rows:continue
                phases={}
                for name in rows[0]['wall_seconds']:
                    values=[r['wall_seconds'][name] for r in rows]
                    phases[name]=dict(mean=statistics.mean(values),stdev=statistics.stdev(values) if len(values)>1 else None)
                elapsed={}
                for name in rows[0]['elapsed_seconds']:
                    values=[r['elapsed_seconds'][name] for r in rows]
                    elapsed[name]=dict(mean=statistics.mean(values),stdev=statistics.stdev(values) if len(values)>1 else None)
                report['summary'].append(dict(N=n,samples=len(rows),phases=phases,elapsed=elapsed))
            save();print(json.dumps(dict(event='completed',N=count,iteration=iteration,warmup=warmup,times=row['wall_seconds'])),flush=True)
    return 0

if __name__=='__main__':raise SystemExit(main())
