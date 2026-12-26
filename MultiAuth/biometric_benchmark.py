"""Independent Rust nodes, shared synthetic MPCAuth inputs, IV-C comparison."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import subprocess
import tempfile

import benchmark
import biometric_dataset as data
import network_profile as net
from compare import records, summarize

ROOT = benchmark.ROOT
TIMES = ("session_ms", "distance_ms", "comparison_ms", "server_online_ms", "authopen_ms")
COUNTS = dict(gates=2032, layers=8, open_batches=11, peer_rounds=56)


def collect(logs, meta, count, warmup):
    setup, = records(logs[0], "RUN")
    client = records(logs[0], "SAMPLE")
    peers = {i: records(logs[i], "NODE") for i in range(1, meta["n"]+1)}
    active = meta["active"]
    for i, rows in [(0, client), *peers.items()]:
        expected = count if i <= active else 0
        if [r["index"] for r in rows] != list(range(1, expected + 1)):
            raise ValueError(f"incorrect sessions for process {i}")
    samples, nodes = [], []
    for j, sample in enumerate(client):
        rows = []
        for node in range(1, active+1):
            item = peers[node][j]
            if any(item[k] != v for k, v in COUNTS.items()):
                raise ValueError("unexpected comparison circuit")
            if item["accepted"] != sample["accepted"] or sample["accepted"] != (meta["case"] != "far"):
                raise ValueError("wrong authentication result")
            if (item["open_bytes"] != 4322 * 160 * (active-1)
                    or item["agreement_bytes"] != 12 * 32 * (active-1)
                    or item["peer_bytes"] != item["agreement_bytes"] + item["open_bytes"]):
                raise ValueError("incorrect traffic or material use")
            rows.append(item)
            nodes.append(dict(**meta, node=node, warmup=j < warmup, **item))
        row = dict(**meta, warmup=j < warmup, **sample, **COUNTS)
        for key in TIMES:
            row[key] = max(item[key] for item in rows)
        for key in ("peer_bytes", "open_bytes", "agreement_bytes"):
            row[key] = sum(item[key] for item in rows)
        row["peer_MiB"] = row["peer_bytes"] / 2**20
        row["peer_MB"] = row["peer_bytes"] / 1e6
        samples.append(row)
    return dict(**meta, **setup), samples, nodes


def run(args, bins, out, certs):
    endpoints = net.configure(None, max(args.nodes)) if args.network == "mpcauth" else None
    tables = {name: [] for name in ("runs", "samples", "nodes", "links", "summary")}
    count = args.iterations + args.warmup
    for n in args.nodes:
        t = args.threshold or n//2+1
        for mode in args.mode:
            active = n if mode == "all" else t
            for case in args.case:
                group = dict(n=n, t=t, active=active, mode=mode, case=case, network=args.network,
                             tls="1.3", security=128)
                runs, samples = [], []
                for trial in range(1, args.runs+1):
                    reg, probe = data.pair(args.dataset, trial, case)
                    meta = dict(**group, run=trial, enrolled_sha256=data.digest(reg), probe_sha256=data.digest(probe))
                    client_env = dict(MULTIAUTH_BIO_REGISTERED=str(reg), MULTIAUTH_BIO_CANDIDATE=str(probe))
                    if endpoints:
                        before = net.queue_bytes()
                    logs = benchmark.execute(bins, 128, t, n, count, args.timeout, endpoints,
                                             dict(MULTIAUTH_CERT_DIR=certs, MULTIAUTH_BIO_MODE=mode),
                                             client_env=client_env)
                    setup, rounds, nodes = collect(logs, meta, count, args.warmup)
                    if endpoints:
                        observed = net.verify_queues(before, net.queue_bytes(), n, active)
                        for (src, dst), size in observed.items():
                            if min(src, dst) > 0 and max(src, dst) > active and size:
                                raise RuntimeError("unexpected inactive server traffic")
                            tables["links"].append(dict(**group, run=trial, src=src, dst=dst, wire_bytes=size))
                    tables["nodes"].extend(nodes)
                    runs.append(setup)
                    samples.extend(rounds)
                    print(f"n={n} t={t} active={active} {case} trial={trial} ok", flush=True)
                summary = list(summarize(group, runs, samples))
                for row in summary:
                    row.update(COUNTS)
                tables["runs"].extend(runs)
                tables["samples"].extend(samples)
                tables["summary"].extend(summary)
                benchmark.write_csv(out/f"n{n}-{mode}-{case}.csv", samples)
    for name, rows in tables.items():
        if rows:
            benchmark.write_csv(out/(name+".csv"), rows)
    return tables


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", nargs="+", type=int, choices=range(3, 11), default=[3])
    parser.add_argument("--threshold", type=int, help="default floor(n/2)+1")
    parser.add_argument("--mode", nargs="+", choices=["all", "threshold"], default=["all"])
    parser.add_argument("--case", nargs="+", choices=data.CASES, default=["near"])
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--network", choices=["local", "mpcauth"], default="mpcauth")
    parser.add_argument("--dataset", type=Path, default=data.DEFAULT)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--csv-only", action="store_true")
    args = parser.parse_args()
    if min(args.runs, args.iterations, args.timeout) < 1 or args.warmup < 0:
        parser.error("invalid experiment counts")
    if args.threshold is not None and not 2 <= args.threshold <= min(args.nodes):
        parser.error("expected 2 <= t <= each n")
    if any(len(set(v)) != len(v) for v in [args.nodes, args.case, args.mode]):
        parser.error("duplicate group")
    binaries = benchmark.build()
    bins = {role: binaries["bio_"+role] for role in ("client", "server")}
    if not args.dataset.exists():
        data.generate(args.dataset, max(10, args.runs))
    data.verify(args.dataset, binaries["bio_verify"], args.runs)
    output = args.output or ROOT/"results"/datetime.now().strftime("bio-%Y%m%d-%H%M%S-%f")
    output.mkdir(parents=True, exist_ok=False)
    config = dict(vars(args), dataset_digest=data.digest(args.dataset/"manifest.json"),
                  binary_sha256={role: data.digest(Path(path)) for role, path in bins.items()},
                  protocol="MultiAuth IV-B/IV-C/IV-E", open_triple_sampling="uniform-Fq",
                  input_validation="trusted-client", limit=1546188227, security=128, tls="1.3",
                  network_targets=None if args.network=="local" else
                  dict(rtt_ms=net.RTT_MS, server_mbps=net.SERVER_MBPS, client_mbps=net.CLIENT_MBPS))
    (output/"config.json").write_text(json.dumps(config, indent=2, default=str)+"\n")
    with tempfile.TemporaryDirectory() as certs:
        subprocess.run(["bash", ROOT.parent/"mpcauth/scripts/generate_paper_auth_test_certs.sh",
                        certs, str(max(args.nodes))], check=True)
        run(args, bins, output, certs)
    print(output, flush=True)
    if not args.csv_only:
        from biometric_report import export
        export(output)


if __name__ == "__main__":
    main()
