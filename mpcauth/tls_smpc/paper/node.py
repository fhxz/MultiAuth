"""Independent experiment participant. Result ACK shares are synthetic-test only."""
import argparse
import json
import os
from pathlib import Path
import time

from ..config import load_cluster,load_json,load_node
from ..native_backend import load_session,write_new_json
from ..native_transport import EMPPortMap
from ..key_exchange_backend import MASCOTTransport
from ..metrics import Recorder,recording
from .session import DEFAULT_ENCRYPTED_SERVER_RECORDS, PaperSession
from .workload import WORKLOADS,chunks,record_layout

def run_node(directory,home,build,result_path,encrypted_server_records=DEFAULT_ENCRYPTED_SERVER_RECORDS,
             workload='mail'):
    directory=Path(directory);cluster=load_cluster(directory/'cluster.json')
    request=load_session(directory/'session.json',cluster);local=load_node(directory/'node.json',cluster)
    emp=EMPPortMap.from_dict(load_json(directory/'emp-transport.json'),cluster)
    mascot=MASCOTTransport.from_dict(load_json(directory/'mascot-transport.json'),cluster)
    inputs=iter(bytes.fromhex(value) for value in json.loads((directory/'test-input-shares.json').read_text()))
    transaction = WORKLOADS[workload]
    layout = record_layout(transaction)
    client=PaperSession(request,local,emp,mascot,directory/'mascot-credentials',home,build,
        lanes=5+len(layout),encrypted_server_records=encrypted_server_records)
    phases={};replies=[]
    diagnostic=os.environ.get('TLS_SMPC_DIAGNOSTIC_BARRIERS')=='1'

    def control_frames():
        channels=[channel for _,channel in client.mesh.peers.values()]
        return sum(c.sent for c in channels),sum(c.received for c in channels)

    def phase(name,fn):
        if diagnostic and name!='system_init':
            client.mesh.agree('tls-operation',dict(benchmark_phase=name,edge='start'))
        sent,received=control_frames()
        recorder=Recorder();start=time.perf_counter()
        client.mesh.recorder=recorder
        try:
            with recording(recorder):fn()
        finally:
            client.mesh.recorder=None
        elapsed=time.perf_counter()-start
        end_sent,end_received=control_frames()
        recorder.add('control.sent_frames',end_sent-sent)
        recorder.add('control.received_frames',end_received-received)
        phases[name]=dict(wall_seconds=elapsed,metrics=recorder.snapshot())
        if diagnostic:
            client.mesh.agree('tls-operation',dict(benchmark_phase=name,edge='end'))
        if client.index==1:print(json.dumps(dict(event='phase',N=cluster.party_count,phase=name,seconds=phases[name]['wall_seconds'])),flush=True)
    try:
        total_start=time.perf_counter()
        phase('system_init',client.initialize)
        offline_start=time.perf_counter()
        phase('handshake_offline',client.prepare_handshake)
        phase('data_offline',lambda:client.prepare_exchange(layout))
        record_circuits=[dict(direction=direction,application_bytes=size,
            gate_count=handle.plan['gate_count'],and_count=handle.plan['and_count'])
            for direction,size,(handle,_) in client.records]
        offline_elapsed=time.perf_counter()-offline_start
        online_start=time.perf_counter()
        phase('tcp_starttls',client.connect_transport)
        phase('handshake_online',client.handshake_online)
        def exchange():
            for request,reply in transaction:
                for part in chunks(request):
                    share=next(inputs)
                    if len(share)!=len(part):raise ValueError('test input share size mismatch')
                    client.write(share)
                replies.append(client.read(len(reply)).hex())
            if next(inputs,None) is not None:raise ValueError('unused test input shares')
        phase('data_online',exchange)
        online_elapsed=time.perf_counter()-online_start
        end_to_end=time.perf_counter()-total_start
        handshake_roles = ('handshake_hkdf', 'application_hkdf', 'client_finished', 'send_cache', 'receive_cache')
        roles = handshake_roles + tuple(direction for direction, _ in layout)
        circuits = []
        for role, handle in zip(roles, client.handles, strict=True):
            circuits.append(dict(role=role, sequence=handle.descriptor['sequence'],
                total_gates=handle.plan['gate_count'], and_gates=handle.plan['and_count'],
                offline_wall_seconds=handle.offline_wall_seconds, online_wall_seconds=handle.online_wall_seconds,
                public_plan_seconds=handle.plan_seconds, native_metrics=handle.metrics))
        raw={}
        for prefix in ('handshake','data'):
            online=phases[prefix+'_online']['metrics'];offline=phases[prefix+'_offline']['metrics']
            # Native runtime emits stored prep measurements only at consume.
            # Keep raw diagnostics, but attribute actual prep components offline.
            raw[prefix]=dict(online)
            for key in list(online):
                if not key.startswith('prepared.'):continue
                if key.startswith('prepared.emp.online.'):continue
                value=online.pop(key)
                if key.startswith(('prepared.emp.preprocess_', 'prepared.emp.independent_',
                                   'prepared.emp.setup', 'prepared.emp.garbled_tables', 'prepared.public_plan.')):
                    offline[key]=offline.get(key,0)+value
                # transport in a persistent worker can include wait-for-work;
                # it is not an additional measured system-init duration.
        # No key, passcode or message shares are exported. The harness compares
        # these fixed public SMTP test replies; it removes shares from reports.
        write_new_json(result_path,dict(participant_id=local.participant_id,phases=phases,
            elapsed_seconds=dict(offline=offline_elapsed,request_to_reply=online_elapsed,
                                 init_to_reply=end_to_end),
            mascot_material_files=client.sum.material_files,
            circuits=circuits,record_circuits=record_circuits,raw_consume_metrics=raw,test_only_ack_shares=replies))
    except BaseException:
        for path in local.state_dir.rglob('*.stderr'):
            for line in path.read_text(errors='replace').splitlines():
                if line.startswith('native diagnostic failed:'):print(line,flush=True)
        raise
    finally:client.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory',type=Path,required=True);p.add_argument('--home',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);p.add_argument('--result',type=Path,required=True)
    p.add_argument('--encrypted-server-records',type=int,default=DEFAULT_ENCRYPTED_SERVER_RECORDS)
    p.add_argument('--workload',choices=WORKLOADS,default='mail')
    a=p.parse_args();run_node(a.directory,a.home,a.build,a.result,a.encrypted_server_records,a.workload)

if __name__=='__main__':main()
