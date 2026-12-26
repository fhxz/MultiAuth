"""Run the Rust client and independent TCP servers, exporting phase and run metrics."""

import argparse
import csv
import json
import os
import re
import signal
import socket
import statistics
import subprocess
import tempfile
import time
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

import network_profile as network

ROOT = Path(__file__).resolve().parent
CLIENT_PHASES = ("Registration", "Preparation", "Online")
SERVER_PHASES = ("Server registration", "Server preparation")
ACTIVE_PHASES = ("Server online", "AuthOpen(d,e)", "AuthOpen(s)")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--network", choices=["mpcauth", "local"], default="mpcauth",
                        help="mpcauth: isolated Linux TCP, RTT 20 ms, server 2 Gbit/s, client 100 Mbit/s; local: unshaped TCP")
    parser.add_argument("--security", type=int, choices=[128], default=128)
    parser.add_argument("--case", type=int, nargs=2, action="append", metavar=("T", "N"),
                        help="repeat for multiple (threshold, server count) pairs")
    parser.add_argument("--iterations", type=int, default=1000, help="authentications per run")
    parser.add_argument("--runs", type=int, default=3, help="independent runs per case")
    parser.add_argument("--warmup", type=int, default=10, help="separate unmeasured trial per case")
    parser.add_argument("--timeout", type=int, help="seconds per run (default scales with iterations)")
    parser.add_argument("--output", type=Path, help="new output directory")
    args = parser.parse_args()
    args.case = args.case or [[3, 5]]
    if args.timeout is None:
        args.timeout = max(180, 60 + max(args.warmup, args.iterations) // 3)
    if min(args.iterations, args.runs, args.timeout) < 1 or args.warmup < 0:
        parser.error("iterations, runs and timeout must be positive, warmup may be zero")
    if any(not 2 <= t <= n for t, n in args.case):
        parser.error("each case requires 2 <= t <= n")
    if len(set(map(tuple, args.case))) != len(args.case):
        parser.error("duplicate case")
    return args


def build():
    result = subprocess.run(
        ["cargo", "build", "--release", "--locked", "--bins", "--message-format=json-render-diagnostics"],
        cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True,
    )
    binaries = {}
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event.get("executable"):
            binaries[event["target"]["name"]] = event["executable"]
    return binaries


def loopback_config(path, n):
    # Hold all bindings until the full set of distinct ports has been chosen.
    with ExitStack() as stack:
        servers = []
        for node in range(1, n + 1):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ip, port = sock.getsockname()
            servers.append(dict(id=node, ip=ip, port=port))
        path.write_text(json.dumps({"servers": servers}))


def execute(binaries, security, t, n, iterations, timeout, endpoints=None, extra_env=None, client_env=None):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as files:
        env = os.environ.copy()
        env.update(extra_env or {})
        if endpoints is not None:
            config = Path(tmp) / "ipfile.json"
            config.write_text(json.dumps({"servers": endpoints}))
            env["MULTIAUTH_CONFIG"] = str(config)
        elif "MULTIAUTH_CONFIG" not in env:
            config = Path(tmp) / "ipfile.json"
            loopback_config(config, n)
            env["MULTIAUTH_CONFIG"] = str(config)
        params = [str(security), str(t), str(n)]
        commands = {i: [binaries["server"], str(i), *params] for i in range(1, n + 1)}
        commands[0] = [binaries["client"], *params, str(iterations)]
        children, logs = {}, {}
        deadline = time.monotonic() + timeout
        try:
            for node, command in commands.items():
                if endpoints is not None:
                    env["MULTIAUTH_SOURCE_IP"] = network.source_ip(node)
                logs[node] = files.enter_context(tempfile.TemporaryFile(mode="w+t"))
                children[node] = subprocess.Popen(
                    command, env=env if node else {**env, **(client_env or {})},
                    start_new_session=True, stdout=logs[node], stderr=subprocess.STDOUT
                )
            pending = set(children)
            while pending:
                for node in list(pending):
                    code = children[node].poll()
                    if code is None:
                        continue
                    if code:
                        logs[node].seek(0)
                        raise RuntimeError(f"node {node} exited with {code}: {logs[node].read()}")
                    pending.remove(node)
                if pending:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"nodes still running: {sorted(pending)}")
                    time.sleep(0.01)
            for log in logs.values():
                log.seek(0)
            return {node: log.read() for node, log in logs.items()}
        finally:
            for proc in children.values():
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            for proc in children.values():
                proc.wait()


def fields(output, label):
    for line in output.splitlines():
        if line.startswith(label + ":"):
            return {k: float(v) if "." in v else int(v)
                    for k, v in re.findall(r"(\w+)=(\d+(?:\.\d+)?)", line)}
    raise ValueError(f"missing metrics for {label}")


def collect(outputs, security, t, n, iterations, run, profile="local"):
    active = [i for i in range(1, n + 1) if "Server online:" in outputs[i]]
    result = fields(outputs[0], "Authentication")
    accepted = result["ACCEPT"]
    rejected = result["REJECT"]
    registered = os.getenv("MULTIAUTH_REGISTERED_ANSWER", "Beijing")
    expected = iterations if os.getenv("MULTIAUTH_ANSWER", registered) == registered else 0
    if len(active) != t or accepted != expected or accepted + rejected != iterations:
        raise ValueError("unexpected participant count or client authentication result")
    meta = dict(security=security, t=t, n=n, participants=",".join(map(str, active)),
                iterations=iterations, run=run)
    shaped = profile == "mpcauth"
    meta.update(network=profile, rtt_target_ms=network.RTT_MS if shaped else "",
                server_mbps=network.SERVER_MBPS if shaped else "",
                client_mbps=network.CLIENT_MBPS if shaped else "")
    nodes = []
    for node, output in outputs.items():
        phases = CLIENT_PHASES if node == 0 else SERVER_PHASES
        if node in active:
            phases += ACTIVE_PHASES
            verdict = fields(output, "Authentication")
            if verdict != dict(accepted=accepted, rejected=rejected, remaining=0):
                raise ValueError(f"server {node} disagrees with client or has unused material")
        for phase in phases:
            values = fields(output, phase)
            count = 1 if phase in ("Registration", "Server registration") else iterations
            if values["count"] != count:
                raise ValueError(f"node {node}: inconsistent {phase} count")
            nodes.append(dict(meta, node=node, phase=phase, **values))

    row = dict(meta, accepted=accepted, rejected=rejected, **fields(outputs[0], "Setup"),
               **fields(outputs[0], "Online latency"))
    for key, phase in zip(("reg", "prep", "online"), CLIENT_PHASES):
        client = fields(outputs[0], phase)
        row[key + "_us"] = client["mean_us"]
        # Count each directed packet once, including server responses and peer messages.
        rows = [item for item in nodes if item["phase"] in (phase, "Server " + phase.lower())]
        sent = sum(item["sent_B"] for item in rows)
        if sent != sum(item["received_B"] for item in rows):
            raise ValueError(f"unbalanced traffic for {phase}")
        row[key + "_bytes"] = sent / client["count"]
    for key, phase in zip(("server_online", "open_de", "open_s"), ACTIVE_PHASES):
        row[key + "_us"] = statistics.mean(r["mean_us"] for r in nodes if r["phase"] == phase)
    return row, nodes


def summarize(rows):
    first = rows[0]
    summary = {k: first[k] for k in ("security", "t", "n", "participants", "iterations",
                                     "network", "rtt_target_ms", "server_mbps", "client_mbps")}
    summary["runs"] = len(rows)
    for key in ("accepted", "rejected"):
        summary[key] = sum(r[key] for r in rows)
    for key in first:
        if key not in summary and key.endswith(("_us", "_ms", "_bytes")):
            values = [r[key] for r in rows]
            summary[key + "_median"] = round(statistics.median(values), 4)
            if len(values) >= 3:
                summary[key + "_trimmed_mean"] = round(statistics.mean(sorted(values)[1:-1]), 4)
            summary[key + "_mean"] = round(statistics.mean(values), 4)
            summary[key + "_sd"] = round(statistics.stdev(values), 4) if len(rows) > 1 else ""
    return summary


def write_csv(path, rows):
    with path.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    args = parse_args()
    output = args.output or ROOT / "results" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    if output.exists():
        raise FileExistsError(f"choose a new output directory: {output}")
    binaries = build()
    endpoints = None
    if args.network == "mpcauth":
        endpoints = network.configure(os.getenv("MULTIAUTH_CONFIG"), max(n for _, n in args.case))
        print(f"MPCAuth TCP: RTT={network.RTT_MS} ms, server={network.SERVER_MBPS} Mbit/s, "
              f"client={network.CLIENT_MBPS} Mbit/s per direction", flush=True)
    else:
        print("Local TCP without shaping", flush=True)
    runs, nodes, summaries = [], [], []
    for t, n in args.case:
        case = []
        for run in range(0 if args.warmup else 1, args.runs + 1):
            count = args.iterations if run else args.warmup
            outputs = execute(binaries, args.security, t, n, count, args.timeout, endpoints)
            row, details = collect(outputs, args.security, t, n, count, run, args.network)
            if run:
                case.append(row)
                nodes.extend(details)
                print(f"t={t} n={n} run={run} online={row['online_us']:.3f} us", flush=True)
        runs.extend(case)
        summaries.append(summarize(case))
    output.mkdir(parents=True)
    write_csv(output / "nodes.csv", nodes)
    write_csv(output / "runs.csv", runs)
    write_csv(output / "summary.csv", summaries)
    print(f"CSV: {output.resolve()}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
