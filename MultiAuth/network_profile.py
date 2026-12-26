"""Linux per-direction TCP shaping for the local MPCAuth experiment."""

import ipaddress
import json
import os
import subprocess
from pathlib import Path

RTT_MS = 20
SERVER_MBPS = 2000
CLIENT_MBPS = 100


def source_ip(node):
    # Distinct source addresses identify the initiator even with shared listener IPs.
    return str(ipaddress.IPv4Address("127.1.0.1") + node)


def isolate():
    """Only the benchmark and its descendants enter these namespaces."""
    if not hasattr(os, "unshare"):
        raise RuntimeError("MPCAuth requires Linux with Python 3.12+ and iproute2")
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    Path("/proc/self/uid_map").write_text(f"0 {uid} 1")
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/gid_map").write_text(f"0 {gid} 1")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    # The 2 Gbit/s path has a 5 MB bandwidth-delay product. Leave room
    # for TCP's buffering overhead, changing only this namespace's limits.
    for key in ("tcp_wmem", "tcp_rmem"):
        path = Path("/proc/sys/net/ipv4", key)
        minimum, initial, maximum = map(int, path.read_text().split())
        if maximum < 32 * 1024**2:
            path.write_text(f"{minimum} {initial} {32 * 1024**2}\n")


def native_base(count):
    # NetIOMP uses less than 500 ports per party count for n <= 10.
    if not 3 <= count <= 10:
        raise ValueError("native comparison supports 3..10 parties")
    return 10000 + 500 * count


def native_ports(count, i, j):
    # Keep in sync with emp-agmpc/netmp.h, NetIOMP group and channel.
    for group in range(2):
        for channel in range(2):
            yield native_base(count) + group * 2 * (count**2 + 1) + 2 * (i * count + j) + channel


def configure(path, n, mpc_counts=()):
    # The client (0) and lower numbered servers initiate each connection.
    # One netem queue per direction prevents unrelated pairs sharing a rate cap.
    if n * (n + 1) > 65534:
        raise ValueError("too many directed links for a single tc hierarchy")
    isolate()
    if path is None:
        endpoints = [{"id": i, "ip": "127.0.0.1", "port": 8000 + i} for i in range(1, n + 1)]
    else:
        endpoints = json.loads(Path(path).read_text())["servers"]
    addresses = {entry["id"]: entry for entry in endpoints}
    if len(addresses) != len(endpoints):
        raise ValueError("duplicate server ID")
    rules = ["qdisc add dev lo root handle 1: htb"]
    queue = 0
    for server in range(1, n + 1):
        if server not in addresses:
            raise ValueError(f"missing server {server}")
        endpoint = addresses[server]
        ip = ipaddress.IPv4Address(endpoint["ip"])
        port = int(endpoint["port"])
        if not ip.is_loopback or not 1 <= port <= 65535:
            raise ValueError("MPCAuth simulation requires IPv4 loopback endpoints")
        for initiator in range(server):
            source = source_ip(initiator)
            rate = CLIENT_MBPS if initiator == 0 else SERVER_MBPS
            directions = (
                f"src_ip {source} dst_ip {ip} dst_port {port}",
                f"src_ip {ip} dst_ip {source} src_port {port}",
            )
            for priority, match in enumerate(directions, start=1):
                queue += 1
                label = f"1:{queue:x}"
                # HTB dispatches to leaves. Each netem leaf sets delay and serialization rate.
                rules.extend([
                    f"class add dev lo parent 1: classid {label} htb rate 100gbit quantum 60000",
                    f"qdisc add dev lo parent {label} netem delay {RTT_MS // 2}ms rate {rate}mbit",
                    f"filter add dev lo protocol ip parent 1: prio {priority} flower "
                    f"ip_proto tcp {match} classid {label}",
                ])
                if initiator:
                    field = "dst_port" if priority == 1 else "src_port"
                    for count in mpc_counts:
                        if count >= server:
                            for native_port in native_ports(count, initiator, server):
                                rules.append(
                                    f"filter add dev lo protocol ip parent 1: prio {priority+2} flower "
                                    f"ip_proto tcp {field} {native_port} classid {label}"
                                )
    subprocess.run(["tc", "-batch", "-"], text=True, input="\n".join(rules) + "\n", check=True)
    return endpoints


def queue_bytes():
    """Bytes observed by each directional HTB class, including TCP/TLS."""
    classes = json.loads(subprocess.check_output(["tc", "-s", "-j", "qdisc", "show", "dev", "lo"]))
    counters = {}
    for item in classes:
        if item["kind"] != "netem":
            continue
        label = item["parent"]
        queue = int(label.split(":")[1], 16)
        server = 1
        while server*(server+1) < queue:
            server += 1
        expected = CLIENT_MBPS if queue <= server*(server-1)+2 else SERVER_MBPS
        options = item["options"]
        if (options["rate"]["rate"] * 8 != expected * 1000000
                or abs(options["delay"]["delay"] * 2000 - RTT_MS) > 0.001):
            raise RuntimeError(f"unexpected tc profile on {label}")
        counters[label] = item["bytes"]
    return counters


def verify_queues(before, after, n, t):
    observed = {}
    for server in range(1, n+1):
        for initiator in range(server):
            for reverse in (0, 1):
                queue = server*(server-1) + initiator*2 + 1 + reverse
                label = f"1:{queue:x}"
                delta = after[label] - before[label]
                if (initiator == 0 or server <= t) and delta <= 0:
                    raise RuntimeError(f"no shaped traffic on link {initiator}, {server}, reverse={reverse}")
                direction = (server, initiator) if reverse else (initiator, server)
                observed[direction] = delta
    return observed
