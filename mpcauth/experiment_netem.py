"""Shared IPv4 link shaping for the local authentication experiments."""
import argparse
from contextlib import ExitStack
from itertools import combinations
import re
import math
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time


def ip_address(index):
    return f"10.77.0.{index + 1}"


def shape(ns, source, count, client_rtt, server_rtt, client_rate, server_rate):
    """Independent egress class per destination. All experiment traffic is IPv4."""
    tc = ["ip", "netns", "exec", ns, "tc"]
    # Unclassified traffic (e.g. ARP) goes directly through the root qdisc.
    subprocess.run(tc + ["qdisc", "add", "dev", "eth0", "root", "handle", "1:", "htb"], check=True)
    for dest in range(count + 1):
        if dest == source:
            continue
        client_link = 0 in (source, dest)
        rate = f"{client_rate if client_link else server_rate}mbit"
        delay = (client_rtt if client_link else server_rtt) / 2
        cls = f"1:{dest+1:x}"
        subprocess.run(tc + ["class", "add", "dev", "eth0", "parent", "1:", "classid", cls,
                             "htb", "rate", rate, "ceil", rate, "quantum", "15000"], check=True)
        subprocess.run(tc + ["qdisc", "add", "dev", "eth0", "parent", cls, "netem",
                             "limit", "10000", "delay", f"{delay:g}ms"], check=True)
        subprocess.run(tc + ["filter", "add", "dev", "eth0", "protocol", "ip", "parent", "1:",
                             "prio", "1", "u32", "match", "ip", "dst", ip_address(dest) + "/32",
                             "flowid", cls], check=True)


def class_bytes(ns, expected_classes):
    # tc class statistics are not emitted as JSON on all iproute2 builds.
    cmd = ["ip", "netns", "exec", ns, "tc", "-s", "class", "show", "dev", "eth0"]
    stats = subprocess.check_output(cmd, text=True, env={**os.environ, "LC_ALL": "C"})
    classes = re.split(r"(?m)^class +", stats)[1:]
    counts = {}
    for block in classes:
        if block.startswith("htb "):
            sent = re.search(r"(?m)^\s*Sent\s+(\d+)\s+bytes\b", block)
            handle = re.match(r"htb 1:([0-9a-fA-F]+)\b", block)
            if sent and handle:
                counts[int(handle[1], 16) - 1] = int(sent[1])
    if len(counts) != expected_classes:
        raise RuntimeError(f"{ns}/eth0: expected {expected_classes} HTB byte counters, "
                           f"found {len(counts)}. tc output: {stats[:500]!r}")
    return counts


def shaped_bytes(ns, expected_classes):
    return sum(class_bytes(ns, expected_classes).values())


def child(stack, cmd, **kwargs):
    proc = subprocess.Popen(cmd, start_new_session=True, **kwargs)
    def stop():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
    stack.callback(stop)
    return proc


def setup_network(args, stack, prefix):
    count = args.servers
    prefix = prefix + "-" + secrets.token_hex(5)
    switch = prefix + "-sw"
    nodes = [f"{prefix}-{i}" for i in range(count + 1)]
    for ns in [switch, *nodes]:
        subprocess.run(["ip", "netns", "add", ns], check=True)
        stack.callback(subprocess.run, ["ip", "netns", "del", ns], check=False)
    fabric = ["ip", "-n", switch, "link"]
    subprocess.run(fabric + ["add", "br0", "type", "bridge"], check=True)
    subprocess.run(fabric + ["set", "br0", "up"], check=True)
    for i, ns in enumerate(nodes):
        port = f"p{i}"
        subprocess.run(fabric + ["add", port, "type", "veth", "peer", "name", "eth0", "netns", ns], check=True)
        subprocess.run(fabric + ["set", port, "master", "br0", "up"], check=True)
        ip = ["ip", "-n", ns]
        subprocess.run(ip + ["link", "set", "lo", "up"], check=True)
        subprocess.run(ip + ["addr", "add", ip_address(i) + "/24", "dev", "eth0"], check=True)
        subprocess.run(ip + ["link", "set", "eth0", "up"], check=True)
        shape(ns, i, count, args.client_rtt_ms, args.server_rtt_ms,
              args.client_rate_mbit, args.server_rate_mbit)

    def inside(i):
        return ["ip", "netns", "exec", nodes[i]]

    print("目标 RTT（ms）：服务器间", args.server_rtt_ms, "客户端链路", args.client_rtt_ms,
          f"；每对链路每方向带宽：服务器间 {args.server_rate_mbit} Mbit/s，客户端链路 {args.client_rate_mbit} Mbit/s", flush=True)
    for i, j in combinations(range(count + 1), 2):
        ping = subprocess.run(inside(i) + ["ping", "-nq", "-c", "5", "-i", "0.2", ip_address(j)],
                              text=True, capture_output=True, check=True)
        print(f"{ip_address(i)} → {ip_address(j)}  {ping.stdout.strip().splitlines()[-1]}", flush=True)

    if args.check_bandwidth:
        # The same receiver covers a client link and a server link, both ways.
        with ExitStack() as probe:
            receiver = child(probe, inside(1) + ["iperf3", "-s"], stdout=subprocess.DEVNULL)
            deadline = time.monotonic() + 5
            while receiver.poll() is None:
                listeners = subprocess.check_output(inside(1) + ["ss", "-Hln", "sport", "=", ":5201"])
                if listeners.strip():
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("iperf3 listener did not start")
                time.sleep(.05)
            else:
                raise RuntimeError("iperf3 exited before the bandwidth probe")
            for i in (0, 2):
                for flags in ([], ["-R"]):
                    subprocess.run(inside(i) + ["iperf3", "-c", ip_address(1), "-t", "3", *flags],
                                   check=True, timeout=20)

    return nodes, inside


def wait_tls(inside, cluster, cert):
    # Probe TLS from the client namespace, outside the timed client operations.
    probe_code = """
import socket, ssl, sys, time
ctx = ssl.create_default_context(cafile=sys.argv[1])
for host, port, name in zip(sys.argv[2::3], sys.argv[3::3], sys.argv[4::3]):
    end = time.monotonic() + 15
    while True:
        try:
            with socket.create_connection((host,int(port)),2) as sock:
                with ctx.wrap_socket(sock, server_hostname=name) as tls:
                    tls.sendall(b'{}\\n')
                    if not tls.recv(4096): raise OSError('empty readiness response')
            break
        except ConnectionRefusedError:
            if time.monotonic() >= end: raise
            time.sleep(.1)
"""
    endpoints = [str(n[k]) for n in cluster["servers"] for k in ("host", "port", "tls_server_name")]
    subprocess.run(inside(0) + [sys.executable, "-c", probe_code, cert/"ca.pem", *endpoints], check=True)


def network_parser(description, repeats):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--servers", type=int, default=3)
    parser.add_argument("--server-rtt-ms", type=float, default=20)
    parser.add_argument("--client-rtt-ms", type=float, default=20)
    parser.add_argument("--server-rate-mbit", type=int, default=2000)
    parser.add_argument("--client-rate-mbit", type=int, default=100)
    parser.add_argument("--repeats", type=int, default=repeats)
    parser.add_argument("--check-bandwidth", action="store_true")
    return parser


def validate_network(parser, args):
    if not 2 <= args.servers <= 253 or args.repeats < 1:
        parser.error("use 2–253 servers (IPv4 /24) and a positive repeat count")
    if not all(math.isfinite(r) and r >= 0 for r in (args.server_rtt_ms, args.client_rtt_ms)):
        parser.error("RTT must be finite and nonnegative")
    if min(args.client_rate_mbit, args.server_rate_mbit) <= 0:
        parser.error("bandwidth limits must be positive (Mbit/s)")
    for tool in ["ip", "tc", "ping", "openssl"] + (["iperf3", "ss"] if args.check_bandwidth else []):
        if not shutil.which(tool):
            parser.error(f"missing executable: {tool}")
    if os.geteuid() != 0:
        parser.error("Linux network namespace and traffic shaping setup requires sudo")
