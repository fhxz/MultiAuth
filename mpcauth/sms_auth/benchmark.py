"""Repeatable local SMS experiment. Independent nodes; only numeric telemetry collected."""

import argparse
from datetime import datetime, timezone
import csv
import json
import math
import os
from pathlib import Path
import platform
import ssl
import statistics
import subprocess
import sys
import time

from tls_smpc.config import local_cluster, load_json
from tls_smpc.key_exchange_backend import MASCOTKeyExchangeBackend, sha256_file
from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import default_binary, write_new_json
from tls_smpc.metrics import Recorder
from test_services.demo import stop, wait_address
from .client import Client
from .demo import PROJECT, wait_node
from .provision import prepare

SCENARIOS = ("success", "wrong_response", "replay", "missing_node")


def distribution(values):
    if not values:
        return dict(n=0, mean=None, median=None, p95=None, stdev=None, minimum=None, maximum=None)
    values = sorted(values)
    return dict(n=len(values), mean=statistics.mean(values), median=statistics.median(values),
        p95=values[math.ceil(0.95*len(values))-1], stdev=statistics.stdev(values) if len(values)>1 else None,
        minimum=values[0], maximum=values[-1])


def summarize(samples):
    groups = []
    for count, scenario in sorted({(s["parties"], s["scenario"]) for s in samples if not s["warmup"]}):
        rows = [s for s in samples if not s["warmup"] and (s["parties"], s["scenario"]) == (count, scenario)]
        passed = [s for s in rows if s["expectation_met"]]
        # Performance distributions contain successful full authentication only.
        timed = [s for s in passed if scenario == "success" and s["measurement_complete"]]
        names = sorted({key for row in timed for key in row["metrics"]})
        groups.append(dict(parties=count, scenario=scenario, attempts=len(rows), expected_outcomes=len(passed),
            expectation_failure_rate=(len(rows)-len(passed))/len(rows),
            authentication_acceptance_rate=sum(s["authentication_complete"] for s in rows)/len(rows),
            incomplete_measurements=sum(not s["measurement_complete"] for s in rows),
            performance_samples=len(timed), metrics={key: distribution([s["metrics"][key] for s in timed
                if type(s["metrics"].get(key)) in (int, float)]) for key in names}))
    return dict(schema="sms-benchmark-summary/v1", percentile_method="nearest-rank", groups=groups)


def aggregate_nodes(records):
    """Times: maximum of local sums, NOT sum across parallel participants.

    Bytes: sum senders once. Received control bytes are retained only as diagnostics.
    EMP transport includes its stage counts: never sum it again with those counts.
    """
    nodes = {}
    for record in records:
        if record.get("schema") != "sms-node-metrics/v1":
            raise ValueError("invalid metrics record")
        values = nodes.setdefault(record["participant_id"], {})
        for name, value in record["metrics"].items():
            if type(value) not in (int, float) or not math.isfinite(value) or value<0:
                raise ValueError("invalid measurement")
            values[name] = values.get(name, 0)+value
    keys = {k for values in nodes.values() for k in values}
    result = {}
    for key in keys:
        values = [node.get(key, 0) for node in nodes.values()]
        prefix = "node_max_sum." if key.endswith(".seconds") else "node_sum."
        result[prefix+key] = max(values) if key.endswith(".seconds") else sum(values)
    return result


def complete_measurements(records, parties, scenario):
    if scenario == "missing_node":
        return False  # expected abort: partial traffic/timings, never a complete sample
    ids = {"node-"+str(i) for i in range(1, parties+1)}
    for pid in ids:
        rows = [r for r in records if r["participant_id"] == pid]
        for operation in ("begin_challenge", "deliver_challenge", "verify_response"):
            status = "rejected" if operation == "verify_response" and scenario == "wrong_response" else {
                "begin_challenge": "awaiting_response", "deliver_challenge": "delivered", "verify_response": "authenticated"}[operation]
            if not any(r["operation"] == operation and r["status"] == status for r in rows):
                return False
        metrics = aggregate_nodes(rows)
        if (metrics.get("node_sum.metrics.errors", 0) or metrics.get("node_sum.emp.incomplete_jobs", 0)
                or metrics.get("node_sum.mascot.incomplete_jobs", 0)
                or metrics.get("node_sum.native.jobs", 0) != metrics.get("node_sum.emp.measured_jobs", -1)
                or metrics.get("node_sum.mascot.measured_jobs") != 1):
            return False
    return True


class Experiment:
    def __init__(self, root, count, args):
        self.root, self.count, self.args = root, count, args
        self.processes, self.logs, self.nodes = [], [], {}
        self.seen = set()

    def launch(self, module, arguments, log_path):
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        log = os.fdopen(fd, "w"); self.logs.append(log)
        process = subprocess.Popen([sys.executable, "-m", module, *map(str, arguments)], cwd=PROJECT,
            stdout=log, stderr=subprocess.STDOUT)
        self.processes.append(process)
        return process

    def start_node(self, participant, suffix=""):
        path = self.root/(participant.id+suffix+".log")
        process = self.launch("sms_auth.server", ["--config", self.root/"nodes"/participant.id/"sms-node.json",
            "--spdz-home", self.args.spdz_home, "--metrics-dir", self.root/"metrics"/participant.id], path)
        self.nodes[participant.id] = process
        wait_node(process, path)

    def start(self):
        start = time.perf_counter()
        self.deployment = prepare(self.root, "alice", "+12025550123", local_cluster(self.count, self.args.base_port),
            service_base_port=self.args.service_base_port, emp_base_port=self.args.emp_base_port,
            gateway_port=self.args.gateway_port, timeout=self.args.timeout,
            defer_registration=getattr(self.args, "defer_registration", False))
        setup = {"provision_seconds": time.perf_counter()-start}
        start = time.perf_counter()
        paper=getattr(self.args,'tls_backend','legacy')=='paper13'
        if paper:
            from tls_smpc.paper.ecdhe import compile_sum
            build=compile_sum(self.args.spdz_home,self.count)
            plan=json.loads((build/'build.json').read_text())
            mascot_binary=self.args.spdz_home/'mascot-party.x'
        else:
            backend = MASCOTKeyExchangeBackend(self.args.spdz_home)
            plan = backend.plan(self.count)
            mascot_binary=backend.binary
        setup["mascot_compile_or_cache_seconds"] = time.perf_counter()-start
        setup["mascot_plan"] = plan
        setup["native_binary_sha256"] = sha256_file(default_binary(self.count))
        setup["mascot_binary_sha256"] = sha256_file(mascot_binary)
        start = time.perf_counter()
        gateway = self.root/"gateway"
        process = self.launch("test_services.sms_gateway", ["serve", "--port", self.args.gateway_port,
            "--cert-file", gateway/"server.pem", "--key-file", gateway/"server.key",
            "--api-key-file", gateway/"api-key.txt", "--state-dir", self.root/"inbox",
            "--metrics-dir", self.root/"gateway-metrics",
            "--handshake-timeout", self.args.timeout, "--request-timeout", self.args.timeout,
            *(["--paper-tls13"] if paper else [])], self.root/"gateway.log")
        wait_address(process, self.root/"gateway.log")
        for participant in self.deployment.cluster.participants:
            self.start_node(participant)
        setup["service_startup_seconds"] = time.perf_counter()-start
        self.client = Client(self.root/"client/client.json")
        write_new_json(self.root/"setup.json", setup)
        return setup

    def close(self):
        for process in reversed(self.processes): stop(process)
        for log in self.logs: log.close()

    def sample(self, scenario, iteration, warmup=False):
        metrics = {"human_input_seconds": None}
        self.client.metrics = Recorder()
        result = dict(parties=self.count, scenario=scenario, iteration=iteration, warmup=warmup,
            expectation_met=False, authentication_complete=False, observed_status="not_started",
            failure_phase=None, error_type=None, measurement_complete=False, metrics=metrics)
        stage = "inspect"
        request_id = None
        start = time.perf_counter()
        def timed(name, function, *args):
            nonlocal stage
            stage = name
            before = time.perf_counter()
            try: return function(*args)
            finally: metrics["client."+name+".seconds"] = time.perf_counter()-before
        try:
            timed("inspect", self.client.inspect, "alice")
            if scenario == "missing_node":
                last = self.deployment.cluster.participants[-1]
                stop(self.nodes[last.id])
                try:
                    timed("challenge", self.client.collective, "begin_challenge", "alice")
                except (OSError, ValueError):
                    result.update(expectation_met=True, observed_status="aborted")
                else:
                    result["observed_status"] = "unexpected_completion"
                return result
            prepared = timed("challenge", self.client.collective, "begin_challenge", "alice")
            round_id = prepared["round_id"]
            result["round_id"] = round_id
            delivery = timed("delivery", self.client.deliver_challenge, "alice", round_id)
            recipient = self.root/"recipients"/round_id
            recipient.mkdir(parents=True, mode=0o700)
            request_id = delivery["nodes"][0]["details"]["delivery"]["request_id"]
            def receive():
                subprocess.run([sys.executable, "-m", "test_services.sms_recipient", "--state-dir", str(self.root/"inbox"),
                    "--request-id", request_id, "--output-file", str(recipient/"challenge.txt")], cwd=PROJECT,
                    capture_output=True, check=True, timeout=15)
                return (recipient/"challenge.txt").read_text().strip()
            challenge = timed("recipient_simulation", receive)
            if scenario == "wrong_response":
                challenge = (bytes([int(challenge[:2], 16)^1])+bytes.fromhex(challenge[2:])).hex()
            verified = timed("verification", self.client.respond, "alice", round_id, challenge)
            accepted = verified["authentication_complete"]
            result.update(authentication_complete=accepted, observed_status=verified["status"],
                expectation_met=(verified["status"] == ("rejected" if scenario == "wrong_response" else "authenticated")))
            if scenario == "replay":
                try:
                    timed("replay", self.client.respond, "alice", round_id, challenge)
                except (OSError, ValueError):
                    result.update(expectation_met=accepted, observed_status="replay_refused", authentication_complete=False)
                else:
                    result.update(expectation_met=False, observed_status="replay_accepted")
        except Exception as exc:
            result.update(failure_phase=stage, error_type=type(exc).__name__, observed_status="error")
        finally:
            metrics["client.end_to_end.seconds"] = time.perf_counter()-start
            metrics["client.automated_without_recipient.seconds"] = metrics["client.end_to_end.seconds"]-metrics.get("client.recipient_simulation.seconds", 0)
            records = []
            for path in sorted((self.root/"metrics").glob("*/*.json")):
                if path not in self.seen:
                    records.append(load_json(path)); self.seen.add(path)
            metrics.update(aggregate_nodes(records))
            metrics.update(self.client.metrics.snapshot())
            self.client.metrics = None
            result["measurement_complete"] = complete_measurements(records, self.count, scenario)
            if request_id is not None:
                gateway_rows = [load_json(p) for p in (self.root/"gateway-metrics").glob("*.json")]
                gateway_rows = [r for r in gateway_rows if r["request_id"] == request_id and r["duplicate"] is False]
                if len(gateway_rows) == 1:
                    for field in ("parse_seconds", "store_seconds", "processing_seconds"):
                        metrics["gateway."+field] = gateway_rows[0][field]
                else:
                    result["measurement_complete"] = False
            if scenario == "replay":
                refused = {r["participant_id"] for r in records if r["operation"] == "verify_response" and r["status"] == "error"}
                result["expectation_met"] &= len(refused) == self.count
            if scenario == "missing_node":
                aborted = {r["participant_id"] for r in records if r["operation"] == "begin_challenge" and r["status"] == "error"}
                result["expectation_met"] &= len(aborted) == self.count-1
                self.start_node(self.deployment.cluster.participants[-1], "-restart-"+str(iteration))
            result["node_records"] = records
        return result


def write_csv(path, samples):
    columns = ["parties", "scenario", "iteration", "warmup", "expectation_met", "authentication_complete",
        "observed_status", "failure_phase", "error_type", "measurement_complete"]
    metric_names = sorted({k for sample in samples for k in sample["metrics"]})
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=columns+metric_names)
        writer.writeheader()
        for sample in samples:
            writer.writerow(dict({k: sample[k] for k in columns}, **sample["metrics"]))


def environment():
    files = [p for root in ("sms_auth", "tls_smpc", "test_services") for p in (PROJECT/root).rglob("*")
             if p.suffix in (".py", ".cpp", ".h", ".mpc") and "runtime" not in p.parts and "__pycache__" not in p.parts]
    files += [PROJECT/path for path in ("emp-agmpc/emp-agmpc/mpc.h", "emp-agmpc/emp-agmpc/abitmp.h",
        "emp-agmpc/emp-agmpc/fpremp.h", "emp-ot/emp-ot/iknp.h")]
    sources = {str(p.relative_to(PROJECT)): sha256_file(p) for p in sorted(files)}
    cpu_model = None
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        cpu_model = next((line.split(":", 1)[1].strip() for line in cpuinfo.read_text().splitlines()
                          if line.startswith("model name") and ":" in line), None)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=PROJECT, capture_output=True, text=True)
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=PROJECT, capture_output=True, text=True)
    return dict(schema="sms-benchmark-environment/v1", created_at=datetime.now(timezone.utc).isoformat(),
        python=sys.version, platform=platform.platform(), machine=platform.machine(), cpu_count=os.cpu_count(),
        cpu_model=cpu_model, git_commit=head.stdout.strip() if head.returncode == 0 else None,
        git_dirty=bool(dirty.stdout) if dirty.returncode == 0 else None,
        openssl=ssl.OPENSSL_VERSION, source_sha256=sources, topology="single-host loopback; independent processes",
        tls="TLS1.2 ECDHE-RSA AES128-GCM SHA256 EMS MFL512", delivery="simulated",
        preprocessing="fresh live MPC preprocessing every operation; compilation cache primed before samples",
        traffic="EMP/control application bytes and gateway TLS records exclude TCP/IP and peer TLS overhead; MASCOT rounded runtime counters",
        time_aggregation="client wall clock; node seconds use maximum of each node's sequential sum, not sum across nodes",
        human_input="not measured; automated recipient delay reported separately", native_compile="external; excluded")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local repeatable SMS benchmark; output contains private experiment bundles")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--parties", type=int, nargs="+", default=[2, 3, 4])
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--scenarios", nargs="+", choices=SCENARIOS, default=["success"])
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--service-base-port", type=int, default=46000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--gateway-port", type=int, default=34443)
    args = parser.parse_args(argv)
    if args.repetitions<1 or args.warmup<0 or any(n not in (2, 3, 4) for n in args.parties):
        parser.error("require repetitions >= 1, warmup >= 0 and parties in 2/3/4")
    samples, root = [], args.output_dir.resolve()
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
        write_new_json(root/"environment.json", dict(environment(), configuration=dict(parties=args.parties,
            repetitions=args.repetitions, warmup=args.warmup, scenarios=args.scenarios, timeout=args.timeout)))
        for count in dict.fromkeys(args.parties):
            experiment = Experiment(root/("parties-"+str(count)), count, args)
            try:
                experiment.start()
                work = [("success", i, True) for i in range(args.warmup)]
                work += [(scenario, i, False) for scenario in dict.fromkeys(args.scenarios) for i in range(args.repetitions)]
                for ordinal, (scenario, iteration, warmup) in enumerate(work):
                    print(json.dumps(dict(event="sample_started", parties=count, scenario=scenario, iteration=iteration, warmup=warmup)), flush=True)
                    sample = experiment.sample(scenario, iteration, warmup)
                    samples.append(sample)
                    write_new_json(root/("sample-%d-%04d.json" % (count, ordinal)), sample)
                    print(json.dumps(dict(event="sample_completed", parties=count, scenario=scenario,
                        expectation_met=sample["expectation_met"], measurement_complete=sample["measurement_complete"])), flush=True)
            finally:
                experiment.close()
        write_new_json(root/"summary.json", summarize(samples))
        write_csv(root/"samples.csv", samples)
        print("Benchmark artifacts: "+str(root))
        return 0 if all(s["expectation_met"] and (s["measurement_complete"] or s["scenario"] == "missing_node") for s in samples) else 2
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS benchmark failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
