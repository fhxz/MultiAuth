"""Analyze successful phase-aligned benchmarks using public numeric logs only.

This accounts for preprocessing executed during authentication. It does not move
that work before the request or measure a preprocessed end-to-end online path.
"""

import argparse
import csv
import json
import math
import os
from pathlib import Path

from tls_smpc.metrics import Recorder, native_metrics
from tls_smpc.native_backend import write_new_json

EMP_OFFLINE = ("emp.setup.seconds", "emp.preprocess_independent.seconds",
               "emp.preprocess_dependent.seconds")
PRF_LABELS = {b"extended master secret": "EMS master secret",
              b"key expansion": "TLS key expansion",
              b"client finished": "Client Finished PRF",
              b"server finished": "Server Finished PRF"}


def description(public):
    op = public.get("operation", {})
    application = public["session"]["application"]
    algorithm = op.get("algorithm", op.get("mode", "equal128"))
    if application == "sms-challenge":
        return "Challenge HMAC", "challenge"
    if application == "sms-format":
        return "Secret HTTP formatting", "request_format"
    if application == "sms-receipt":
        return ("Receipt comparison" if algorithm != "equal128" else "Receipt boolean opening"), "receipt"
    if application != "sms-delivery":
        raise ValueError("unexpected SMS application")
    if algorithm == "tls12-prf-sha256":
        return PRF_LABELS[bytes.fromhex(op["label_hex"])], "tls_handshake"
    if algorithm == "sha256-public-prefix-suffix":
        return "Finished transcript SHA256", "tls_handshake"
    if algorithm == "equal128":
        return "Server Finished comparison", "tls_handshake"
    if algorithm in ("gcm-encrypt", "gcm-decrypt"):
        aad = bytes.fromhex(op["aad_hex"])
        if len(aad) != 13:
            raise ValueError("invalid TLS record AAD")
        kind = aad[8]
        group = {22: "tls_handshake", 23: "tls_application", 21: "tls_close"}[kind]
        label = {22: "Finished", 23: "HTTP request" if algorithm == "gcm-encrypt" else "HTTP receipt",
                 21: "close_notify"}[kind]
        return label+" "+algorithm, group
    raise ValueError("unknown SMS operation")


def totals(values):
    offline = sum(values[k] for k in EMP_OFFLINE) if "emp.setup.seconds" in values else values["mascot.preprocess.seconds"]
    online = values.get("emp.online.seconds", values.get("mascot.online.seconds"))
    process = values["process_seconds"]
    overhead = process-offline-online
    if overhead < -0.001:
        raise ValueError("phase timers exceed process time")
    return dict(offline_seconds=offline, online_seconds=online,
                process_other_seconds=overhead, process_seconds=process)


def summarize_jobs(jobs, node_ids, wall_seconds):
    nodes = {}
    for pid in node_ids:
        numbers = dict(offline_seconds=0., online_seconds=0., process_other_seconds=0., process_seconds=0.)
        for job in jobs:
            if set(job["nodes"]) != set(node_ids):
                raise ValueError("missing participant measurement")
            for key, value in totals(job["nodes"][pid]).items():
                numbers[key] += value
        numbers["pipeline_other_seconds"] = wall_seconds-numbers["process_seconds"]
        if numbers["pipeline_other_seconds"] < -0.001:
            raise ValueError("serial process times exceed client wall clock")
        nodes[pid] = numbers
    # Choose ONE participant for every column, so columns remain additive.
    reference = max(node_ids, key=lambda pid: nodes[pid]["process_seconds"])
    rows = []
    for job in jobs:
        rows.append({**{k: job[k] for k in ("job_id", "name", "group", "sequence", "and_count", "gate_count")},
                     **totals(job["nodes"][reference])})
    groups = {}
    for row in rows:
        group = groups.setdefault(row["group"], dict(calls=0, offline_seconds=0., online_seconds=0.,
            process_other_seconds=0., process_seconds=0., and_count=0))
        group["calls"] += 1
        for key in ("offline_seconds", "online_seconds", "process_other_seconds", "process_seconds"):
            group[key] += row[key]
        group["and_count"] += row["and_count"] or 0
    return dict(reference_participant=reference, per_node=nodes, totals=nodes[reference], groups=groups,
                operations=sorted(rows, key=lambda r: r["process_seconds"], reverse=True))


def analyze(sample_path):
    sample_path = Path(sample_path)
    sample = json.loads(sample_path.read_text())
    if (sample["scenario"] != "success" or not sample["authentication_complete"]
            or not sample["measurement_complete"] or not sample["expectation_met"]):
        raise ValueError("require a successful complete authentication sample")
    ids = ["node-"+str(i) for i in range(1, sample["parties"]+1)]
    nodes_root = sample_path.parent/("parties-"+str(sample["parties"]))/"nodes"
    jobs = {}
    for pid in ids:
        native_count = 0
        for log in sorted((nodes_root/pid).rglob("native.stderr")):
            public = json.loads((log.parent/"started.json").read_text())["public"]
            if public["session"]["nonce"] != sample["round_id"]:
                continue
            result = json.loads((log.parent/"result.json").read_text())
            if result["status"] != "completed" or result["participant_id"] != pid:
                raise ValueError("incomplete native operation")
            recorder = Recorder()
            native_metrics(log.read_text(), recorder)
            values = recorder.snapshot()
            if values["emp.measured_jobs"] != 1 or values["emp.phase_barrier_jobs"] != 1:
                raise ValueError("native log lacks aligned phase measurements; rebuild and rerun")
            values["process_seconds"] = result["elapsed_ms"]/1000
            name, group = description(public)
            metadata = dict(job_id=result["job_id"], name=name, group=group,
                sequence=public.get("operation", {}).get("sequence"),
                and_count=result.get("and_count", 127), gate_count=result.get("gate_count"))
            job = jobs.setdefault(result["job_id"], dict(**metadata, nodes={}))
            if any(job[k] != v for k, v in metadata.items()) or pid in job["nodes"]:
                raise ValueError("inconsistent or duplicate native job")
            job["nodes"][pid] = values
            native_count += 1
        records = [r for r in sample["node_records"] if r["participant_id"] == pid]
        if native_count != sum(r["metrics"].get("native.jobs", 0) for r in records):
            raise ValueError("native operation count mismatch")
        kex_records = [r["metrics"] for r in records if r["metrics"].get("mascot.measured_jobs")]
        if len(kex_records) != 1 or kex_records[0]["mascot.measured_jobs"] != 1:
            raise ValueError("require exactly one measured key exchange")
        metrics = kex_records[0]
        kex = jobs.setdefault("mascot-key-exchange", dict(job_id="mascot-key-exchange", name="P256 ECDHE",
            group="tls_handshake", sequence=None, and_count=None, gate_count=None, nodes={}))
        kex["nodes"][pid] = {k: metrics[k] for k in ("mascot.preprocess.seconds", "mascot.online.seconds")}
        kex["nodes"][pid]["process_seconds"] = metrics["mascot.process.seconds"]
    report = summarize_jobs(list(jobs.values()), ids, sample["metrics"]["client.end_to_end.seconds"])
    report.update(schema="sms-phase-profile/v1", source_sample=sample_path.name,
        parties=sample["parties"], client_wall_seconds=sample["metrics"]["client.end_to_end.seconds"],
        accounting="one reference participant; EMP end-of-phase barriers enabled; MASCOT runtime breakdown",
        offline_definition="EMP setup + independent + dependent preprocessing + MASCOT preprocessing",
        online_definition="EMP online + MASCOT online, excluding non-MPC RPC/application work",
        limitation="in-request phase accounting, not an executed preprocessed online authentication; no persistent TLS sample",
        client_metrics={k:v for k,v in sample["metrics"].items() if k.startswith("client.")})
    # Export only explicit names, numeric telemetry and public job identifiers.
    if not all(math.isfinite(v) for n in report["per_node"].values() for v in n.values()):
        raise ValueError("invalid timing")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    report = analyze(args.sample)
    args.output_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    write_new_json(args.output_dir/"profile.json", report)
    with os.fdopen(os.open(args.output_dir/"operations.csv", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "w") as f:
        writer = csv.DictWriter(f, fieldnames=list(report["operations"][0]))
        writer.writeheader(); writer.writerows(report["operations"])
    print(json.dumps(dict(reference=report["reference_participant"], wall=report["client_wall_seconds"],
                          **report["totals"]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
