"""Real pre-request EMP preparation of SMS challenge HMACs, not full SMS auth."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from tls_smpc.config import local_cluster
from tls_smpc.contracts import LocalShare, PublicBytes, hex_digest
from tls_smpc.crypto import HMAC_SHA256, PrivateCryptoRequest
from tls_smpc.native_backend import canonical_json, write_new_json
from tls_smpc.preprocessing import PreparedCrypto, ready_line
from test_services.demo import stop, wait_address
from .challenge import ChallengeBackend, ChallengeRound, response_message
from .config import NodeBundle
from .demo import PROJECT, wait_node
from .client import Client
from tls_smpc.key_exchange_demo import default_spdz_home
from .provision import prepare
from .storage import Store
from . import protocol


def node(args):
    bundle = NodeBundle(args.node_config)
    store = Store(bundle.store_dir, bundle.deployment, bundle.local.participant_id)
    store.acquire()
    handles = []
    try:
        profile = store.load("alice")
        round_ = ChallengeRound.for_profile(bundle.deployment, profile, hex_digest(args.round_id, "round_id"))
        session = round_.session(bundle.deployment)
        offline_start = time.perf_counter()
        for participant in session.cluster.participants:
            template = PrivateCryptoRequest(session.session_id, bundle.local.participant_id, participant.index-1,
                HMAC_SHA256, LocalShare("sms-challenge", bytes(32)),
                PublicBytes(response_message(session, participant.index)), recipient_index=participant.index)
            handles.append(PreparedCrypto.prepare(session, bundle.local, bundle.emp, template, args.lease_seconds))
        offline = time.perf_counter()-offline_start
        print(canonical_json(dict(event="ready", participant_id=bundle.local.participant_id,
            round_id=args.round_id, private_inputs_supplied=False)), flush=True)
        idle_start = time.perf_counter()
        command = json.loads(sys.stdin.readline(1024))
        if command != dict(operation="begin_challenge", round_id=args.round_id):
            raise ValueError("invalid online activation")
        idle = time.perf_counter()-idle_start
        online_start = time.perf_counter()
        request = dict(protocol=protocol.PROTOCOL, deployment_digest=bundle.deployment.binding,
            operation="begin_challenge", username="alice", round_id=args.round_id)
        run = store.reserve(request)
        # ChallengeBackend samples the fresh random contribution only NOW.
        summary = ChallengeBackend(bundle, prepared=handles).prepare(profile, args.round_id, store.save_challenge)
        reply = protocol.response(request, bundle.local.participant_id, "awaiting_response",
                                  dict(profile=profile.public_summary(), challenge=summary))
        write_new_json(run/"result.json", reply)
        online = time.perf_counter()-online_start
        result = dict(event="challenge_completed", participant_id=bundle.local.participant_id,
            round_id=args.round_id, offline_prepare_seconds=offline, online_challenge_seconds=online,
            idle_seconds=idle, authentication_complete=False, sms_sent=False,
            challenge_generated_after_ready=True)
        write_new_json(bundle.store_dir/"preprocessing-summary.json", result)
        print(canonical_json(result), flush=True)
    finally:
        for handle in handles: handle.close()
        store.close()


def run(args):
    root = args.output_dir.resolve()
    begin = time.perf_counter()
    deployment = prepare(root, "alice", "+12025550123", local_cluster(args.parties, args.base_port),
        service_base_port=args.service_base_port, emp_base_port=args.emp_base_port,
        gateway_port=args.gateway_port, timeout=args.timeout)
    provision_seconds = time.perf_counter()-begin
    round_id = secrets.token_hex(32)
    processes, logs = [], []
    try:
        start = time.perf_counter()
        for index in range(1, args.parties+1):
            log = os.fdopen(os.open(root/("preprocessing-node-%d.log"%index), os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb")
            logs.append(log)
            process = subprocess.Popen([sys.executable, "-m", "sms_auth.preprocessing_demo", "--node-config",
                str(root/"nodes"/("node-%d"%index)/"sms-node.json"), "--round-id", round_id,
                "--lease-seconds", str(args.lease_seconds)], cwd=PROJECT, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=log)
            processes.append(process)
        for i, process in enumerate(processes, 1):
            expected = dict(event="ready", participant_id="node-%d"%i, round_id=round_id, private_inputs_supplied=False)
            if json.loads(ready_line(process, args.timeout)) != expected:
                raise ValueError("node readiness mismatch")
        offline = time.perf_counter()-start
        print(canonical_json(dict(event="all_nodes_ready", offline_prepare_wall_seconds=offline)), flush=True)
        idle_start = time.perf_counter()
        time.sleep(args.idle_seconds)
        idle = time.perf_counter()-idle_start
        start = time.perf_counter()
        activation = (canonical_json(dict(operation="begin_challenge", round_id=round_id))+"\n").encode("ascii")
        for process in processes:
            process.stdin.write(activation); process.stdin.flush()
        results = []
        for i, process in enumerate(processes, 1):
            result = json.loads(ready_line(process, args.timeout))
            if (result.get("event") != "challenge_completed" or result.get("participant_id") != "node-%d"%i
                    or result.get("round_id") != round_id or result.get("challenge_generated_after_ready") is not True):
                raise ValueError("online challenge result mismatch")
            results.append(result)
        online = time.perf_counter()-start
        for process in processes:
            process.communicate(timeout=10)
            if process.returncode:
                raise ValueError("node exited unsuccessfully")
        authentication = None
        if args.authenticate:
            authentication = authenticate(root, deployment, round_id, args, processes, logs, start)
        report = dict(schema="sms-challenge-preprocessing-demo/v1", parties=args.parties,
            stage="challenge-only", authentication_complete=False, sms_sent=False,
            offline_prepare_wall_seconds=offline, online_challenge_wall_seconds=online, idle_seconds=idle,
            provision_seconds=provision_seconds, challenge_generated_after_all_nodes_ready=True,
            tls_preprocessing_implemented=False, mascot_preprocessing_implemented=False, nodes=results)
        if authentication is not None:
            report.update(authentication, stage="full-authentication-with-prepared-challenge")
        write_new_json(root/"preprocessing-summary.json", report)
        print(json.dumps(report, indent=2))
    finally:
        for process in reversed(processes): stop(process)
        for process in processes:
            for pipe in (process.stdin, process.stdout):
                if pipe is not None: pipe.close()
        for log in logs: log.close()


def authenticate(root, deployment, round_id, args, processes, logs, online_start):
    """Consume the actual pending round saved by independent challenge workers.

    Normal servers acquire the stores after the challenge workers have exited.
    Their startup remains inside online_auth_wall_seconds; never subtract it.
    """
    def launch(module, arguments, path):
        log = os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb")
        logs.append(log)
        process = subprocess.Popen([sys.executable,"-m",module,*map(str,arguments)], cwd=PROJECT,
            stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        return process
    gateway = root/"gateway"
    started = time.perf_counter()
    process = launch("test_services.sms_gateway", ["serve", "--port", args.gateway_port,
        "--cert-file", gateway/"server.pem", "--key-file", gateway/"server.key",
        "--api-key-file", gateway/"api-key.txt", "--state-dir", root/"inbox",
        "--handshake-timeout", args.timeout, "--request-timeout", args.timeout], root/"gateway.log")
    wait_address(process, root/"gateway.log")
    for participant in deployment.cluster.participants:
        log = root/(participant.id+".log")
        process = launch("sms_auth.server", ["--config", root/"nodes"/participant.id/"sms-node.json",
            "--spdz-home", args.spdz_home, "--metrics-dir", root/"online-metrics"/participant.id], log)
        wait_node(process, log)
    startup = time.perf_counter()-started
    client = Client(root/"client/client.json")
    started = time.perf_counter()
    client.inspect("alice")
    delivery = client.deliver_challenge("alice", round_id)
    delivery_seconds = time.perf_counter()-started
    request_id = delivery["nodes"][0]["details"]["delivery"]["request_id"]
    started = time.perf_counter()
    subprocess.run([sys.executable,"-m","test_services.sms_recipient", "--state-dir",str(root/"inbox"),
        "--request-id", request_id, "--output-file",str(root/"received-challenge.txt")],
        cwd=PROJECT,capture_output=True,check=True,timeout=15)
    recipient_seconds = time.perf_counter()-started
    started = time.perf_counter()
    verified = client.respond("alice", round_id, (root/"received-challenge.txt").read_text().strip())
    verification_seconds = time.perf_counter()-started
    if not verified["authentication_complete"]:
        raise ValueError("prepared challenge authentication rejected")
    online_auth_seconds = time.perf_counter()-online_start
    try:
        client.respond("alice", round_id, (root/"received-challenge.txt").read_text().strip())
    except (OSError, ValueError):
        replay_rejected = True
    else:
        raise ValueError("prepared challenge was replayed")
    records = [json.loads(p.read_text()) for p in (root/"online-metrics").glob("*/*.json")]
    rejected = {r["participant_id"] for r in records if r["round_id"] == round_id
                and r["operation"] == "verify_response" and r["status"] == "error"}
    if rejected != {p.id for p in deployment.cluster.participants}:
        raise ValueError("missing all-node replay rejection evidence")
    return dict(authentication_complete=True, sms_sent=True, delivery="simulated", replay_rejected=replay_rejected,
        online_auth_wall_seconds=online_auth_seconds,
        service_startup_seconds=startup, startup_in_online=True, online_delivery_seconds=delivery_seconds,
        recipient_simulation_seconds=recipient_seconds, verification_seconds=verification_seconds,
        includes_fresh_tls_and_mascot_preprocessing=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--node-config", type=Path)
    p.add_argument("--round-id")
    p.add_argument("--output-dir", type=Path)
    p.add_argument("--parties", type=int, choices=(2,3,4), default=3)
    p.add_argument("--base-port", type=int, default=42000)
    p.add_argument("--emp-base-port", type=int, default=35000)
    p.add_argument("--service-base-port", type=int, default=46000)
    p.add_argument("--gateway-port", type=int, default=34443)
    p.add_argument("--timeout", type=float, default=600)
    p.add_argument("--authenticate", action="store_true")
    p.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    p.add_argument("--lease-seconds", type=int, default=600)
    p.add_argument("--idle-seconds", type=float, default=1)
    args = p.parse_args(argv)
    if not 0 <= args.idle_seconds <= 60 or not 1 <= args.lease_seconds <= 3600:
        p.error("invalid idle duration or preparation lease")
    if args.node_config is None and args.output_dir is None:
        p.error("--output-dir is required")
    try:
        node(args) if args.node_config else run(args)
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS preprocessing demo failed ("+type(exc).__name__+")", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
