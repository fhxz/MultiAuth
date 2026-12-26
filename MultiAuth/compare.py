"""Paired question/answer benchmark. See COMPARISON.md for metric definitions."""
import argparse
import csv
import json
import os
import secrets
import statistics
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

import benchmark as bench
import network_profile as net


def build_native(root, build, n):
    target = f"paper_auth_mpc_{n}"
    subprocess.run(["cmake", "-S", root, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                    f"-DPAPER_AUTH_PARTIES={n}"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cmake", "--build", build, "--target", target, "-j4"], check=True)
    return describe(build / "bin", n)


def describe(directory, n):
    binary = directory / f"paper_auth_mpc_{n}"
    description = json.loads(subprocess.check_output([binary, "--describe"]))
    if description["server_count"] != n:
        raise ValueError("wrong circuit size")
    return str(binary), description["circuit_digest"]


def job(n, digest):
    servers = [dict(host="127.0.0.1", tls_server_name=f"server-{i:03}.example.test",
                    mpc_base_port=net.native_base(n)) for i in range(1, n+1)]
    return json.dumps(dict(servers=servers, listen_host="127.0.0.1",
                           job_id=secrets.token_hex(32), circuit_digest=digest))


def records(output, tag):
    return [json.loads(line[len(tag)+1:]) for line in output.splitlines() if line.startswith(tag+" ")]


def collect(logs, case, run, count, warmup):
    header = dict(**case, run=run)
    registration, = records(logs[0], "RUN")
    samples = records(logs[0], "SAMPLE")
    nodes = {i: records(logs[i], "NODE") for i in range(1, case["n"]+1)}
    for i, rows in [(0, samples), *nodes.items()]:
        expected = count if i <= case["t"] else 0
        if [r["index"] for r in rows] != list(range(1, expected+1)):
            raise ValueError(f"unexpected rounds for node {i}")
    rows = []
    for k, sample in enumerate(samples):
        metrics = [node[k]["metrics"] for node in nodes.values() if node]
        row = dict(**header, **sample, warmup=k < warmup)
        for phase in ("init", "offline", "online"):
            row["server_"+phase+"_ms"] = max(m[phase+"_ns"] for m in metrics)/1e6
            row[phase+"_bytes"] = sum(m[phase+"_bytes"] for m in metrics)
        row["peer_MB"] = (row["init_bytes"]+row["offline_bytes"]+row["online_bytes"])/1e6
        row["peer_MiB"] = row["peer_MB"] * 1e6 / 2**20
        rows.append(row)
    return dict(**header, **registration), rows


def summarize(case, runs, samples):
    measured = [r for r in samples if not r["warmup"]]
    stats = {"median": statistics.median, "mean": statistics.mean,
             "trimmed_mean": lambda xs: statistics.mean(sorted(xs)[1:-1]) if len(xs) >= 3 else None}
    for name, fn in stats.items():
        result = dict(**case, statistic=name, runs=len(runs), samples=len(measured))
        for group in (runs, measured):
            for key in group[0]:
                if key.endswith(("_ms", "_MB", "_MiB", "_bytes")):
                    values = [r[key] for r in group if r[key] is not None]
                    value = fn(values) if values else None
                    result[key] = round(value, 6) if value is not None else None
        yield result


def export_medians(path, summaries):
    fields = ["scheme", "n", "t", "registration_cold_ms", "registration_warm_ms",
              "registration_compute_ms", "prepare_compute_ms", "offline_ms", "server_online_ms",
              "user_wait_ms", "unprepared_ms", "auth_cold_ms", "peer_MB", "peer_MiB"]
    with path.open("x", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["方案", "节点数量", "门限", "冷注册等待（ms）", "热注册等待（ms）",
                         "注册计算及编码（ms）", "用户Prepare计算（ms）", "完整离线时间（ms）",
                         "服务器在线时间（ms）", "已准备用户等待（ms）", "未准备用户等待（ms）",
                         "冷认证等待（ms）", "服务器间通信量（MB）", "服务器间通信量（MiB）"])
        for row in summaries:
            if row["statistic"] == "median":
                writer.writerow([row[k] for k in fields])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, nargs="+", default=[3], choices=range(3, 11))
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--network", choices=["local", "mpcauth"], default="mpcauth")
    parser.add_argument("--mpcauth", type=Path, default=bench.ROOT.parent/"mpcauth")
    parser.add_argument("--native-bin-dir", type=Path, help="reuse prebuilt benchmark binaries")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if min(args.runs, args.iterations, args.timeout) < 1 or args.warmup < 0 or len(set(args.nodes)) != len(args.nodes):
        parser.error("positive counts, nonnegative warmup and unique nodes required")
    output = args.output or bench.ROOT/"results"/datetime.now().strftime("paired-%Y%m%d-%H%M%S-%f")
    output.mkdir(parents=True)
    binaries = bench.build()
    target = Path(os.environ.get("CARGO_TARGET_DIR", bench.ROOT/"target")).resolve()
    native = {n: (describe(args.native_bin_dir, n) if args.native_bin_dir else
                  build_native(args.mpcauth, target/"paired-mpc", n)) for n in args.nodes}
    count = args.iterations + args.warmup
    all_runs, all_samples, summaries, links = [], [], [], []
    with tempfile.TemporaryDirectory() as certs:
        subprocess.run(["bash", args.mpcauth/"scripts/generate_paper_auth_test_certs.sh",
                        certs, str(max(args.nodes))], check=True)
        endpoints = net.configure(None, max(args.nodes), args.nodes) if args.network == "mpcauth" else None
        for n in args.nodes:
            for mode, t in [("multiauth", n//2+1), ("multiauth", n), ("mpcauth", n)]:
                case = dict(scheme=mode, t=t, n=n, network=args.network, tls=True)
                runs, samples = [], []
                for run in range(1, args.runs+1):
                    print(case, run, flush=True)
                    env = dict(MULTIAUTH_COMPARE=mode, MULTIAUTH_CERT_DIR=certs,
                               MPC_BINARY=native[n][0], MPC_JOB=job(n, native[n][1]))
                    if endpoints:
                        before = net.queue_bytes()
                    logs = bench.execute(binaries, 128, t, n, count, args.timeout, endpoints, env)
                    reg, rounds = collect(logs, case, run, count, args.warmup)
                    if endpoints:
                        deltas = net.verify_queues(before, net.queue_bytes(), n, t)
                        for (src, dst), size in deltas.items():
                            links.append(dict(**case, run=run, src=src, dst=dst, wire_bytes=size))
                    runs.append(reg)
                    samples.extend(rounds)
                    bench.write_csv(output/f"{mode}-{t}-{n}-{run}.csv", rounds)
                    bench.write_csv(output/f"{mode}-{t}-{n}-{run}-setup.csv", [reg])
                all_runs.extend(runs)
                all_samples.extend(samples)
                summaries.extend(summarize(case, runs, samples))
    for name, rows in (("runs", all_runs), ("samples", all_samples), ("summary", summaries)):
        bench.write_csv(output/(name+".csv"), rows)
    export_medians(output/"medians.csv", summaries)
    if links:
        bench.write_csv(output/"links.csv", links)
    print(output)


if __name__ == "__main__":
    main()
