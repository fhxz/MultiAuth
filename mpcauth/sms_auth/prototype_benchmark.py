"""Finite N-process SMS prototype with honest offline/online wall-clock timing."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import write_new_json
from tls_smpc.preprocessing import ready_line
from .benchmark import Experiment, distribution, environment
from .challenge import ChallengeRound, response_message
from .demo import PROJECT
from .storage import PHONE_BYTES


class Prototype(Experiment):
    def start_node(self, participant, suffix=""):
        log = os.fdopen(os.open(self.root/(participant.id+".log"),
                               os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w")
        self.logs.append(log)
        process = subprocess.Popen([sys.executable, "-m", "sms_auth.experiment_worker", "--config",
            str(self.root/"nodes"/participant.id/"sms-node.json"), "--spdz-home", str(self.args.spdz_home),
            "--tls-backend",self.args.tls_backend],
            cwd=PROJECT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, start_new_session=True)
        self.processes.append(process)
        self.nodes[participant.id] = process
        value = json.loads(ready_line(process, 30))
        if value != dict(status="worker_ready", participant_id=participant.id):
            raise ValueError("invalid experiment worker readiness")

    def request(self, participant, value):
        process = self.nodes[participant.id]
        process.stdin.write((json.dumps(value)+"\n").encode("ascii"))
        process.stdin.flush()
        return json.loads(ready_line(process, self.args.timeout+30))

    def all(self, pool, value, inputs=None, expected=None):
        futures = [pool.submit(self.request, p, dict(value, **(inputs or {}).get(p.id, {})))
                   for p in self.deployment.cluster.participants]
        result = [f.result() for f in futures]
        self.events.append(dict(command=value["command"], round_id=value.get("round_id"), results=result))
        if expected is not None and any(r["status"] != expected for r in result):
            raise ValueError("not all experiment workers completed "+value["command"]+": "+
                             ",".join(r["status"]+"/"+r.get("error_type", "") for r in result))
        return result


def split_phone(phone, participants):
    # User-side enrollment only. No node credential/challenge shares are read.
    value = bytes([len(phone)])+phone.encode("ascii")+bytes(PHONE_BYTES-1-len(phone))
    shares = [secrets.token_bytes(PHONE_BYTES) for _ in participants[:-1]]
    last = bytearray(value)
    for part in shares:
        for i, byte in enumerate(part): last[i] ^= byte
    shares.append(bytes(last))
    return {p.id: dict(phone_share=share.hex()) for p, share in zip(participants, shares)}


def run(args):
    root = args.output_dir.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    args.defer_registration = True
    experiment = Prototype(root/"deployment", args.parties, args)
    experiment.events = []
    report = dict(schema="sms-prototype-benchmark/v1", parties=args.parties, tls_mode=args.tls_mode,
        tls_version="TLS1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256", delivery="simulated",
        human_input_seconds=None, system_init_seconds=None, runtime_mode=args.runtime_mode,
        tls_setup_seconds=None, teardown_seconds=None,
        application_preprocessing_offline=args.tls_mode == "established", samples=[], complete=False)
    paper=args.tls_backend=='paper13'
    report.update(tls_backend=args.tls_backend,handshake_offline_seconds=None,diagnostic=args.diagnostic)
    if paper:
        report.update(tls_version='TLS1.3',cipher='TLS_AES_128_GCM_SHA256',
            registration_includes_connection=True,mascot_batch=args.mascot_batch)
    metadata = environment()
    metadata.update(runtime="finite independent participant processes; private user pipes; authenticated MPC channels",
        preprocessing=("fresh EMP material prepared before user input for HMAC/format/receipt and TLS application records; TLS setup separate"
                       if args.tls_mode == "established" else "HMAC/format/receipt prepared offline; TLS handshake and record preprocessing remain online"))
    write_new_json(root/"environment.json", metadata)
    def timed(call):
        started = time.perf_counter()
        result = call()
        return result, time.perf_counter()-started
    def event(name, seconds):
        print(json.dumps(dict(event=name, seconds=seconds)), flush=True)
    try:
        experiment.start()
        with ThreadPoolExecutor(max_workers=args.parties) as pool:
            enrollment = secrets.token_hex(32)
            if args.runtime_mode == "persistent":
                _, report["system_init_seconds"] = timed(lambda: experiment.all(pool,
                    dict(command="initialize", username="alice", epoch=secrets.token_hex(32)), expected="initialized"))
                event("system_init", report["system_init_seconds"])
            if paper:
                _,report['handshake_offline_seconds']=timed(lambda:experiment.all(pool,
                    dict(command='prepare_tls'),expected='tls_prepared'))
                event('handshake_offline',report['handshake_offline_seconds'])
            if args.tls_mode == "established" and not paper:
                _, report["tls_setup_seconds"] = timed(lambda: experiment.all(pool,
                    dict(command="connect", username="alice", round_id=enrollment), expected="tls_ready"))
                event("tls_setup", report["tls_setup_seconds"])
            # Warmups are full authentications after SMS-confirmed registration.
            for index in range(1+args.warmup+args.rounds):
                registration = index == 0
                round_id = secrets.token_hex(32)
                round_ = ChallengeRound(experiment.deployment.binding, "alice", enrollment,
                                       experiment.deployment.credential_id, round_id)
                session = round_.session(experiment.deployment)
                request_id = session.session_id
                sample = dict(kind="registration" if registration else "authentication", round_id=round_id,
                    warmup=0<index<=args.warmup, offline_seconds=None, online_seconds=None,
                    accepted=False, replay_rejected=False)
                report["samples"].append(sample)
                _, sample["offline_seconds"] = timed(lambda: experiment.all(pool,
                    dict(command="prepare", username="alice", enrollment_id=enrollment, round_id=round_id,
                         registration=registration, tls_mode=args.tls_mode), expected="ready"))
                event(sample["kind"]+"_offline", sample["offline_seconds"])
                if args.idle_seconds:
                    time.sleep(args.idle_seconds)
                # Registration timer includes user-side phone sharing. All timers
                # end only after the client has received every node's decision.
                started = time.perf_counter()
                if paper and registration:
                    _, report['tls_setup_seconds']=timed(lambda:experiment.all(pool,
                        dict(command='connect',username='alice',round_id=enrollment),expected='tls_ready'))
                    event('tls_online_setup',report['tls_setup_seconds'])
                inputs = split_phone("+12025550123", experiment.deployment.cluster.participants) if registration else None
                delivery, sample["request_to_delivery_seconds"] = timed(lambda: experiment.all(pool,
                    dict(command="begin", round_id=round_id), inputs, expected="delivered"))
                if any(r["request_id"] != request_id or r["round_id"] != round_id for r in delivery):
                    raise ValueError("delivery response binding mismatch")
                recipient = root/(round_id+"-recipient.txt")
                def receive():
                    subprocess.run([sys.executable, "-m", "test_services.sms_recipient", "--state-dir",
                        str(experiment.root/"inbox"), "--request-id", request_id, "--output-file", str(recipient)],
                        cwd=PROJECT, capture_output=True, check=True, timeout=15)
                    return bytes.fromhex(recipient.read_text().strip())
                challenge, sample["recipient_seconds"] = timed(receive)
                responses = {p.id: dict(response_hex=hmac.digest(challenge, response_message(session, p.index), "sha256").hex())
                             for p in experiment.deployment.cluster.participants}
                verified, sample["response_to_result_seconds"] = timed(lambda: experiment.all(pool,
                    dict(command="verify", round_id=round_id), responses,
                    expected="registered" if registration else "authenticated"))
                sample["online_seconds"] = time.perf_counter()-started
                if any(r["accepted"] is not True or r["round_id"] != round_id for r in verified):
                    raise ValueError("verification response binding mismatch")
                sample["accepted"] = True
                event(sample["kind"]+"_online", sample["online_seconds"])
                experiment.all(pool, dict(command="verify", round_id=round_id), responses, expected="error")
                sample["replay_rejected"] = True
                if args.tls_mode == "cold":
                    _, sample["teardown_seconds"] = timed(lambda: experiment.all(pool, dict(command="close"), expected="closed"))
            if args.tls_mode == "established":
                _, report["teardown_seconds"] = timed(lambda: experiment.all(pool, dict(command="close"), expected="closed"))
        report["authentication"] = {name: distribution([s[name] for s in report["samples"]
            if s["kind"] == "authentication" and not s["warmup"]]) for name in ("offline_seconds", "online_seconds")}
        expected_jobs = len(report["samples"])*(5 if args.tls_mode == "established" else 3)
        if paper:
            from .codec import request_template
            from test_services.receipt import compact_receipt
            request_bytes=len(request_template(experiment.deployment.target.server_name,'0'*64,compact=True)[0])
            reply_bytes=len(compact_receipt('0'*64))
            records=(request_bytes+46)//47+(reply_bytes+46)//47
            expected_jobs=5+len(report['samples'])*(3+records)
            report.update(request_bytes=request_bytes,reply_bytes=reply_bytes,records_per_authentication=records)
        for participant in experiment.deployment.cluster.participants:
            paths = [p for p in (experiment.root/"nodes"/participant.id).rglob("result.json")
                     if "native-prepared" in p.parts or "native-prepared-aead" in p.parts]
            if len(paths) != expected_jobs:
                raise ValueError("incomplete prepared job evidence")
            for path in paths:
                value = json.loads(path.read_text())
                if (value["status"] != "completed" or value["metrics"]["emp.measured_jobs"] != 1
                        or value["metrics"]["emp.incomplete_jobs"] != 0):
                    raise ValueError("failed or incomplete prepared job")
        report["validated_prepared_jobs_per_node"] = expected_jobs
        report["complete"] = True
        with (root/"stages.csv").open("x") as out:
            names = ("kind", "warmup", "offline_seconds", "online_seconds", "request_to_delivery_seconds",
                     "recipient_seconds", "response_to_result_seconds", "accepted", "replay_rejected")
            writer = csv.DictWriter(out, names, extrasaction="ignore")
            writer.writeheader(); writer.writerows(report["samples"])
        print(json.dumps(report, indent=2), flush=True)
        return 0
    finally:
        try:
            write_new_json(root/"summary.json", report)
            write_new_json(root/"node-events.json", experiment.events)
        finally:
            experiment.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--parties", type=int, choices=(2,3,4), default=3)
    parser.add_argument("--runtime-mode", choices=("persistent", "fresh"), default="persistent",
                        help="persistent: initialize native lanes before preprocessing; fresh: per-job baseline")
    parser.add_argument("--tls-mode", choices=("established", "cold"), default="established")
    parser.add_argument('--tls-backend',choices=('legacy','paper13'),default='legacy')
    parser.add_argument('--diagnostic',action='store_true')
    parser.add_argument('--mascot-batch',type=int,default=1024)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--idle-seconds", type=float, default=0)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--spdz-home", type=Path)
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--service-base-port", type=int, default=46000)
    parser.add_argument("--gateway-port", type=int, default=34443)
    args = parser.parse_args(argv)
    if args.spdz_home is None:
        from tls_smpc.paper.ecdhe import default_home
        args.spdz_home=default_home() if args.tls_backend=='paper13' else default_spdz_home()
    if args.tls_backend=='paper13' and (args.tls_mode!='established' or args.runtime_mode!='persistent'):
        parser.error('paper13 requires persistent runtime and established connection mode')
    if not 64<=args.mascot_batch<=1048576:parser.error('invalid MASCOT batch size')
    os.environ['TLS_SMPC_DIAGNOSTIC_BARRIERS']='1' if args.diagnostic else '0'
    os.environ['TLS_SMPC_EXPERIMENT_NO_FSYNC']='0' if args.diagnostic else '1'
    os.environ['TLS_SMPC_MASCOT_BATCH']=str(args.mascot_batch)
    if not 1<=args.rounds<=100 or not 0<=args.warmup<=10 or not 0<=args.idle_seconds<=60:
        parser.error("invalid rounds/warmup/idle bounds")
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS prototype failed: "+str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
