"""Run N-party stored-share biometric authentication on shaped IPv4 links."""
from contextlib import ExitStack
import csv
import json
from datetime import datetime
import math
from pathlib import Path
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from experiment_netem import (child, class_bytes, ip_address, network_parser, setup_network,
                              validate_network, wait_tls)
from .certificates import generate
from .mpc import DEFAULT_SPDZ, compile_program
from .mpc_parameters import DEFAULT_POLICY, load_policy
from .mpc_store import init_node
from .preprocessing import DEFAULT_WIDE_EDABIT, add_offline_option, offline_binary, positive_batch
from .offline_monitor import OfflineMonitor
from .protocol import load_json, write_json
from .fixtures import pair, digest
from .vectors import synthetic_candidate, synthetic_face_encoding


COLUMNS = ("节点数量", "注册等待时间（ms）", "认证离线时间（ms）", "认证在线时间（ms）",
           "用户认证等待时间（ms）", "服务器间通信量（MB）")


def record_metrics(path, label, count, values):
    row = [count, *(f"{ms:.3f}" for ms in values[:-1]), f"{values[-1]:.6f}"]
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        if new_file:
            writer.writerow(COLUMNS)
        writer.writerow(row)
    print(label, "\t".join(COLUMNS), "\t".join(map(str, row)), sep="\n", flush=True)


def prepare_round(servers, root, inside, config, public_certs, round_id, binary, timeout, wide_edabit=DEFAULT_WIDE_EDABIT,
                  limb_batch=None, binary_batch=None, offline_batch=None, dabit_batch=None,
                  output=None, reserve_mib=2048, policy_path=DEFAULT_POLICY):
    workdirs = {node["server_id"]: root / node["server_id"] / "preprocessing" / round_id for node in servers}
    monitor = OfflineMonitor(output, workdirs, round_id, reserve_mib) if output else None
    with ExitStack() as workers:
        if monitor:
            monitor.sample()

            def preserve_logs():
                for name, work in workdirs.items():
                    log = work / "offline.log"
                    if log.exists():
                        shutil.copyfile(log, output / f"{round_id}-{name}-offline.log")

            workers.callback(preserve_logs)
        pending = {}
        for i, node in enumerate(servers, 1):
            name = node["server_id"]
            cmd = inside(i) + [sys.executable, "-m", "biometric_auth.preprocessing",
                               "--config", config, "--server-id", name, "--state-dir", root / name,
                               "--identity-dir", root / ("id-" + name), "--public-certs", public_certs,
                               "--round-id", round_id, "--binary", binary, "--timeout", str(timeout),
                               "--wide-edabit", wide_edabit, "--policy", policy_path]
            for flag, value in (("--limb-batch", limb_batch), ("--binary-batch", binary_batch),
                                ("--offline-batch", offline_batch), ("--dabit-batch", dabit_batch)):
                if value is not None:
                    cmd.extend([flag, str(value)])
            pending[name] = child(workers, cmd)
        deadline = time.monotonic() + timeout + 60
        while pending:
            if monitor:
                monitor.sample()
            for name, proc in list(pending.items()):
                status = proc.poll()
                if status is None:
                    continue
                if status:
                    raise RuntimeError(f"{name}: offline generation failed (exit {status})")
                del pending[name]
            if pending:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"offline generation timed out at {list(pending)}")
                time.sleep(0.1)
        if monitor:
            print(f"离线生成器合计 RSS 采样峰值：{monitor.peak_kib / 1024:.1f} MiB", flush=True)


def run_trials(args, root, stack, inside, address=ip_address):
    count = args.servers
    servers = []
    for index in range(1, count + 1):
        name = f"bio-{index:03d}"
        servers.append(dict(server_id=name, server_index=index, host=address(index),
                            listen_host=address(index), port=28000 + index, mpc_port=29000 + index,
                            tls_server_name=name + ".example.test"))
    cluster = dict(schema="bio-vector-cluster/v1", server_count=count, servers=servers)
    cfg, source, cert = root / "cluster.json", root / "client.json", root / "tls"
    write_json(cfg, cluster)
    write_json(source, dict(schema="bio-vector-client/v1", host=address(0), port=0))
    policy = load_policy()[0]
    if args.assume_valid_inputs:
        policy["input_validation"] = "trusted-client"
    policy_path = root / "policy.json"
    write_json(policy_path, policy)
    compile_program(DEFAULT_SPDZ, policy, count)
    generator = offline_binary()
    generate(cluster, cert)
    public = root / "public"
    public.mkdir()
    for party, node in enumerate(servers):
        name = node["server_id"]
        identity = init_node(root / ("id-" + name), cluster, name)
        pem = identity / f"P{party}.pem"
        shutil.copy2(pem, public / pem.name)
        child(stack, inside(party + 1) + [sys.executable, "-m", "biometric_auth.server",
              "--config", cfg, "--server-id", name, "--state-dir", root / name,
              "--cert-file", cert / (name + ".pem"), "--key-file", cert / (name + ".key"),
              "--identity-dir", identity, "--public-certs", public, "--mpc-timeout", str(args.timeout),
              "--require-preprocessed", "--hide-sensitive", "--policy", policy_path], stdout=subprocess.DEVNULL)
    wait_tls(inside, cluster, cert)
    rows = []
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    output = Path(__file__).resolve().parent / "measurements" / f"{stamp}-{count}party-{uuid4().hex[:8]}"
    output.mkdir(parents=True)
    write_json(output / "policy.json", policy)
    print(f"实验记录目录：{output}", flush=True)
    fields = ("registration_ms", "offline_ms", "online_ms", "authentication_ms", "server_traffic_mb")
    for r in range(1, args.repeats + 1):
        round_id = "round_" + uuid4().hex
        if getattr(args, "dataset", None):
            enrollment, probe = pair(args.dataset, r, args.case)
            template, candidate = enrollment.read_bytes(), probe.read_bytes()
            with (output / "samples.jsonl").open("a") as log:
                print(json.dumps(dict(sample=r, case=args.case, registered=digest(enrollment),
                                      candidate=digest(probe))), file=log)
        else:
            template = synthetic_face_encoding()
            candidate = synthetic_candidate(template, args.case)
        values = {}
        for operation, vector in (("enroll", template), ("authenticate", candidate)):
            path = root / (operation + ".json")
            metrics = root / (operation + "-metrics.json")
            if isinstance(vector, bytes):
                path.write_bytes(vector)
            else:
                write_json(path, vector)
            options = []
            if operation == "authenticate":
                print(f"第 {r} 轮：服务器开始离线预处理", flush=True)
                prepare_round(servers, root, inside, cfg, public, round_id, generator, getattr(args, "offline_timeout", args.timeout), args.wide_edabit,
                              args.limb_batch, args.binary_batch, args.offline_batch, args.dabit_batch,
                              output, args.offline_reserve_mib, policy_path)
                records = []
                with (output / "offline-profile.jsonl").open("a") as profiles:
                    for node in servers:
                        profile_path = root / node["server_id"] / "preprocessing" / round_id / "profile.json"
                        record = load_json(profile_path)
                        records.append(record)
                        print(json.dumps(dict(trial=r, **record)), file=profiles)
                material_mib = sum(row["material_file_bytes"] for row in records) / 1024**2
                print(f"各节点离线材料目录逻辑大小合计：{material_mib:.3f} MiB")
                slowest = max(records, key=lambda record: record["offline_ms"])
                print(f"离线分项（{slowest['server_id']} 耗时 / 全部服务器发送量）")
                for name in sorted(set().union(*(item["stages"] for item in records)),
                                   key=lambda key: -slowest["stages"].get(key, {}).get("ms", 0)):
                    stage_ms = slowest["stages"].get(name, {}).get("ms", 0)
                    sent = sum(item["stages"].get(name, {}).get("sent_bytes", 0) for item in records)
                    print(f"  {name:<30} {stage_ms:10.3f} ms  {sent / 1024**2:10.3f} MB")
                print(f"第 {r} 轮：所有节点预处理完成，客户端开始认证", flush=True)
                options = ["--wait-verdict", "--round-id", round_id]
            subprocess.run(inside(0) + [sys.executable, "-m", "biometric_auth.client", operation,
                           "--config", cfg, "--client-config", source, "--username", f"alice{r}",
                           "--credential-id", "bio", "--vector-file", path, "--ca-file", cert / "ca.pem",
                           "--receipt-file", root / "receipt.json", "--metrics-file", metrics,
                           "--timeout", str(args.timeout + 60), "--hide-sensitive", *options], check=True)
            values.update(load_json(metrics))
        if values["accepted"] != (args.case != "far"):
            raise RuntimeError("unexpected verdict for synthetic candidate")
        missing = [key for key in fields if values.get(key) is None]
        if missing:
            raise RuntimeError("incomplete experiment metrics: " + ", ".join(missing))
        row = [values[k] for k in fields]
        rows.append(row)
        record_metrics(output / "samples.csv", f"第 {r} 轮", count, row)
    averages = [statistics.mean(column) for column in zip(*rows)]
    record_metrics(output / "summary.csv", f"{len(rows)} 轮平均", count, averages)


def main():
    parser = network_parser(__doc__, repeats=3)
    parser.add_argument("--assume-valid-inputs", action="store_true", help="assume trusted, range-checked client templates; compute only the secret distance test")
    parser.add_argument("--dataset", type=Path, help="shared face128 synthetic dataset, one sample per trial")
    parser.add_argument("--case", choices=("same", "near", "far"), default="near")
    parser.add_argument("--timeout", type=float, help="MASCOT timeout in seconds (default: 1200, ten-party offline: 5400)")
    parser.add_argument("--offline-reserve-mib", type=positive_batch, default=2048, help="host MemAvailable reserve during offline generation")
    add_offline_option(parser)
    args = parser.parse_args()
    validate_network(parser, args)
    args.offline_timeout = args.timeout if args.timeout is not None else (5400 if args.servers == 10 else 1200)
    if args.timeout is None:
        args.timeout = 1200
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("timeout must be positive and finite")

    def terminate(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory(prefix="bio-netem-") as tmp, ExitStack() as stack:
        nodes, inside = setup_network(args, stack, "bio")
        before = [class_bytes(ns, args.servers) for ns in nodes]
        run_trials(args, Path(tmp), stack, inside)
        for i, (ns, initial) in enumerate(zip(nodes, before)):
            counts = class_bytes(ns, args.servers)
            for dest, old in initial.items():
                delta = counts[dest] - old
                print(f"{ip_address(i)} → {ip_address(dest)} 限速队列发送 {delta} B")
                if delta <= 0:
                    raise RuntimeError("no traffic through shaped link")


if __name__ == "__main__":
    main()
