"""Measure offline TLS, SMS-confirmed enrollment and a separate authentication."""

import argparse
import csv
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import write_new_json
from .benchmark import Experiment, environment
from .demo import PROJECT


def measure(function, *args):
    start = time.perf_counter()
    result = function(*args)
    return result, time.perf_counter()-start


def receive(root, experiment, delivery):
    request_id = delivery["nodes"][0]["details"]["delivery"]["request_id"]
    path = root/(delivery["round_id"]+"-recipient.txt")
    subprocess.run([sys.executable, "-m", "test_services.sms_recipient", "--state-dir",
        str(experiment.root/"inbox"), "--request-id", request_id, "--output-file", str(path)],
        cwd=PROJECT, capture_output=True, check=True, timeout=15)
    return path.read_text().strip()


def check_evidence(experiment, round_id, final_status):
    records = [json.loads(p.read_text()) for p in (experiment.root/"metrics").glob("*/*.json")]
    records = [r for r in records if r["round_id"] == round_id]
    for p in experiment.deployment.cluster.participants:
        rows = [r for r in records if r["participant_id"] == p.id]
        ready = next(r for r in rows if r["operation"] == "prepare_tls" and r["status"] == "tls_ready")
        delivered = next(r for r in rows if r["operation"] == "deliver_challenge" and r["status"] == "delivered")
        verified = next(r for r in rows if r["operation"] == "verify_response" and r["status"] == final_status)
        assert ready["metrics"]["sms.offline_tls_handshake.calls"] == 1
        assert ready["metrics"]["mascot.measured_jobs"] == 1
        assert delivered["metrics"]["sms.prepared_tls_take.calls"] == 1
        assert not delivered["metrics"].get("sms.tls_handshake.calls", 0)
        assert not delivered["metrics"].get("mascot.jobs", 0)
        for record in (ready, delivered, verified):
            assert not any(record["metrics"].get(k, 0) for k in
                ("metrics.errors", "emp.incomplete_jobs", "mascot.incomplete_jobs"))
        assert any(r["operation"] == "verify_response" and r["status"] == "error" for r in rows)


def reject_replay(client, round_id, challenge):
    try:
        client.respond("alice", round_id, challenge)
    except (ValueError, OSError):
        return
    raise ValueError("replay accepted")


def run(args):
    root = args.output_dir.resolve()
    root.mkdir(parents=True, mode=0o700, exist_ok=False)
    metadata = environment()
    metadata["preprocessing"] = "TLS fully established offline before registration and authentication; challenge HMAC also prepared before authentication; application record/format preprocessing remains online"
    write_new_json(root/"environment.json", metadata)
    args.defer_registration = True
    experiment = Experiment(root/"deployment", args.parties, args)
    report = dict(schema="sms-three-stage-benchmark/v2", parties=args.parties,
        registration_offline_seconds=None, registration_seconds=None,
        offline_prepare_seconds=None, online_auth_seconds=None,
        registration_complete=False, authentication_complete=False, phone_ownership_verified=False,
        delivery="simulated", human_input_seconds=None, stage="infrastructure",
        offline_scope="pre-established-live-tls; authentication also prepares challenge-hmac",
        tls_and_mascot_handshake_in_online=False, application_preprocessing_in_online=True)
    def event(name, seconds):
        print(json.dumps(dict(event=name, seconds=seconds)), flush=True)
    try:
        experiment.start()
        client = experiment.client
        registration_round = secrets.token_hex(32)
        report["registration_round_id"] = registration_round
        report["stage"] = "registration_offline_tls"
        _, report["registration_offline_seconds"] = measure(client.prepare_tls, "alice", registration_round)
        event("registration_tls_ready", report["registration_offline_seconds"])
        time.sleep(args.idle_seconds)

        report["stage"] = "registration_confirmation"
        start = time.perf_counter()
        # Public registration API reuses send_challenge(); respond() commits it.
        delivery, send_seconds = measure(client.register, "alice", "+12025550123", registration_round)
        challenge, receive_seconds = measure(receive, root, experiment, delivery)
        registered, verify_seconds = measure(client.respond, "alice", registration_round, challenge)
        report["registration_seconds"] = time.perf_counter()-start
        if not registered["registration_complete"] or registered["authentication_complete"]:
            raise ValueError("registration confirmation failed")
        report.update(registration_complete=True, registration_online=dict(
            submit_shares_and_send_sms_seconds=send_seconds, recipient_simulation_seconds=receive_seconds,
            response_and_confirmation_seconds=verify_seconds))
        event("registration_confirmed", report["registration_seconds"])
        reject_replay(client, registration_round, challenge)
        check_evidence(experiment, registration_round, "registered")
        report["registration_replay_rejected_by_all_nodes"] = True
        report["registration_online_has_no_handshake"] = True

        round_id = secrets.token_hex(32)
        report["round_id"] = round_id
        report["stage"] = "authentication_offline"
        start = time.perf_counter()
        _, hmac_seconds = measure(client.collective, "prepare_challenge", "alice", round_id)
        _, tls_seconds = measure(client.prepare_tls, "alice", round_id)
        report["offline_prepare_seconds"] = time.perf_counter()-start
        report["authentication_offline"] = dict(challenge_hmac_seconds=hmac_seconds, tls_handshake_seconds=tls_seconds)
        event("authentication_all_ready", report["offline_prepare_seconds"])
        _, report["idle_seconds"] = measure(time.sleep, args.idle_seconds)

        report["stage"] = "online_authentication"
        start = time.perf_counter()
        _, challenge_seconds = measure(client.collective, "begin_prepared_challenge", "alice", round_id)
        delivery, delivery_seconds = measure(client.deliver_challenge, "alice", round_id)
        challenge, receive_seconds = measure(receive, root, experiment, delivery)
        verified, verify_seconds = measure(client.respond, "alice", round_id, challenge)
        report["online_auth_seconds"] = time.perf_counter()-start
        if not verified["authentication_complete"] or verified["registration_complete"]:
            raise ValueError("authentication failed")
        report.update(authentication_complete=True, online=dict(challenge_request_to_reply_seconds=challenge_seconds,
            tls_delivery_seconds=delivery_seconds, recipient_simulation_seconds=receive_seconds,
            response_to_final_result_seconds=verify_seconds), verified_nodes=[r["participant_id"] for r in verified["nodes"]])
        reject_replay(client, round_id, challenge)
        check_evidence(experiment, round_id, "authenticated")
        report.update(stage="complete", infrastructure_excluded=True,
            online_has_no_handshake=True, replay_rejected_by_all_nodes=True)
        with os.fdopen(os.open(root/"stages.csv", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w") as f:
            writer = csv.writer(f)
            writer.writerow(("stage", "seconds"))
            for stage in ("registration_offline", "registration", "offline_prepare", "online_auth"):
                writer.writerow((stage, report[stage+"_seconds"]))
        print(json.dumps(report, indent=2))
        return 0
    finally:
        try:
            write_new_json(root/"summary.json", report)
        finally:
            experiment.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--parties", type=int, choices=(2,3,4), default=3)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--idle-seconds", type=float, default=1)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--service-base-port", type=int, default=46000)
    parser.add_argument("--gateway-port", type=int, default=34443)
    args = parser.parse_args(argv)
    if not 0 <= args.idle_seconds <= 60:
        parser.error("idle seconds must be between 0 and 60")
    try:
        return run(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS three-stage benchmark failed ("+type(exc).__name__+")", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
