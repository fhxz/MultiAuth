"""Real file-backed MASCOT offline/online split; every directory is one-use."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from ..config import digest
from ..key_exchange import P, validate_point
from ..key_exchange_backend import sha256_file, tree_digest
from ..metrics import CURRENT, mascot_metrics
from ..native_backend import write_new_json

ROOT=Path(__file__).resolve().parents[1]
OFFLINE_SYSCALLS = ('connect', 'accept', 'accept4', 'openat', 'close', 'read', 'write',
                    'readv', 'writev', 'fsync', 'fdatasync', 'recvfrom', 'sendto')


def record_offline_syscalls(summary, recorder):
    row = r'^\s*[\d.]+\s+([\d.]+)\s+\d+\s+(\d+)(?:\s+\d+)?\s+(\w+)\s*$'
    found = 0
    for seconds, calls, name in re.findall(row, summary, re.MULTILINE):
        if name in OFFLINE_SYSCALLS:
            recorder.add(f'paper.mascot.syscalls.{name}.seconds', float(seconds))
            recorder.add(f'paper.mascot.syscalls.{name}.calls', int(calls))
            found += 1
    if not found:
        raise ValueError('missing MASCOT syscall summary')

def default_home():
    return ROOT/'runtime/spdz-paper'

def compile_sum(home,count):
    home=Path(home).resolve()
    if type(count) is not int or not 2<=count<=16:raise ValueError('unsupported participant count')
    source=ROOT/'native/crypto/key_exchange/p256_sum.mpc'
    binaries=[home/name for name in ('mascot-offline.x','mascot-party.x')]
    if not all(p.is_file() for p in binaries):raise ValueError('build real mascot-offline.x and mascot-party.x first')
    spec=dict(N=count,source=sha256_file(source),runtime=[sha256_file(p) for p in binaries],
        compiler=tree_digest(home/'Compiler'))
    cache=ROOT/'runtime/paper-sum';cache.mkdir(parents=True,exist_ok=True)
    work=cache/digest(spec)
    with (cache/(digest(spec)+'.lock')).open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not (work/'build.json').exists():
            work.mkdir(exist_ok=True)
            shutil.copyfile(source,work/'p256_sum.mpc')
            env=dict(os.environ,PYTHONHASHSEED='0',PYTHONPATH=str(ROOT/'runtime/python'))
            run=subprocess.run([sys.executable,str(home/'compile.py'),'-P',str(P),'p256_sum.mpc',str(count)],
                cwd=work,env=env,capture_output=True,text=True,timeout=300)
            if run.returncode:raise RuntimeError('sum circuit compilation failed: '+run.stderr[-2000:])
            write_new_json(work/'build.json',dict(spec=spec,programs_digest=tree_digest(work/'Programs'),
                compiler_report=run.stdout+run.stderr))
        saved=json.loads((work/'build.json').read_text())
        if saved['spec']!=spec or saved['programs_digest']!=tree_digest(work/'Programs'):
            raise ValueError('sum circuit cache changed')
    return work

class PreparedSum:
    def __init__(self,session,local,transport,credentials,home,build):
        self.session,self.local=session,local
        self.home=Path(home).resolve();self.party=session.cluster.participant(local.participant_id).index-1
        self.work=local.state_dir/'paper-ecdhe'/session.session_id
        self.work.mkdir(parents=True,exist_ok=False,mode=0o700)
        self.used=False;self.process=None
        data=self.work/'Player-Data';data.mkdir(mode=0o700)
        certs,key=transport.credentials(credentials,self.party)
        for i,cert in enumerate(certs):(data/f'P{i}.pem').write_bytes(cert)
        private=data/f'P{self.party}.key';private.write_bytes(key);private.chmod(0o600)
        subprocess.run(['openssl','rehash',str(data)],check=True,capture_output=True)
        shutil.copytree(Path(build)/'Programs',self.work/'Programs')
        hosts=self.work/'hosts.txt'
        hosts.write_text(''.join(f'{p.host}:{p.mpc_port}\n' for p in session.cluster.participants))
        self.batch_size=int(os.environ.get('TLS_SMPC_MASCOT_BATCH','1024'))
        if not 64<=self.batch_size<=1048576:raise ValueError('invalid MASCOT batch size')
        self.args=['-N',str(session.cluster.party_count),'-p',str(self.party),'-ip',str(hosts),
            '-P',str(P),'-S','40','-e','-b',str(self.batch_size),'-B','5']
        self.program=f'p256_sum-{session.cluster.party_count}'

    def _run(self,binary,extra):
        offline = binary == 'mascot-offline.x'
        command = [str(self.home/binary),*self.args,*extra,self.program]
        trace = offline and os.environ.get('TLS_SMPC_MASCOT_SYSCALLS') == '1'
        if trace:
            command = ['strace', '--kill-on-exit', '-f', '-c', '-w', '-e',
                       'trace='+','.join(OFFLINE_SYSCALLS), '--', *command]
        start=time.perf_counter()
        self.process=subprocess.Popen(command,cwd=self.work,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        launched = time.perf_counter()
        try:
            out,err=self.process.communicate(timeout=self.session.timeout_seconds)
            if self.process.returncode:raise RuntimeError(f'{binary} failed: '+err[-2000:])
            recorder=CURRENT.get()
            if recorder:
                stage = 'offline' if offline else 'online'
                recorder.add(f'paper.mascot.{stage}.seconds',time.perf_counter()-start)
                recorder.add(f'paper.mascot.{stage}.popen.seconds',launched-start)
                if trace:
                    record_offline_syscalls(err, recorder)
                if not offline:
                    mascot_metrics(out+'\n'+err,recorder)
            return out
        finally:
            if self.process.poll() is None:self.process.kill();self.process.wait()

    def prepare(self):
        self._run('mascot-offline.x',[])
        # Numeric evidence only; never retain material bytes or MAC keys.
        self.material_files={str(p.relative_to(self.work/'Player-Data')):p.stat().st_size
            for p in (self.work/'Player-Data').rglob('*') if p.is_file()
            and not p.suffix in ('.pem','.key') and not p.is_symlink()}
        recorder=CURRENT.get()
        if recorder:
            recorder.add('paper.mascot.material_bytes',sum(self.material_files.values()))
            recorder.add('paper.mascot.batch_size',self.batch_size)
        write_new_json(self.work/'ready.json',dict(session_id=self.session.session_id,status='ready',fake_preprocessing=False))
        return self

    def consume(self,point,binding):
        if self.used or not (self.work/'ready.json').exists():raise ValueError('sum preparation unavailable or consumed')
        self.used=True
        write_new_json(self.work/'consumed.json',dict(status='consumed',binding=binding))
        if not re.fullmatch('[0-9a-f]{64}',binding):raise ValueError('invalid online binding')
        raw=bytes.fromhex(binding)
        values=[int.from_bytes(raw[i:i+8],'little') for i in range(0,32,8)]+list(validate_point(point))
        path=self.work/'Player-Data'/f'Input-P{self.party}-0'
        path.write_text(' '.join(map(str,values))+'\n');path.chmod(0o600)
        try:
            out=self._run('mascot-party.x',['-F','-v','-OF','.','--options','no_memory_output'])
            values=re.findall(r'^SUM_SHARE=(\d+)$',out,re.M)
            if len(values)!=32 or out.splitlines().count('SUM_DONE=1')!=1 or any(int(x)>255 for x in values):
                raise ValueError('invalid sum result')
            return bytes(map(int,values))
        finally:
            self.close()

    def close(self):
        if self.process is not None and self.process.poll() is None:self.process.kill();self.process.wait()
        # Preprocessing, private inputs and MAC keys must never survive consumption/cancel.
        shutil.rmtree(self.work/'Player-Data',ignore_errors=True)
