"""Temporary local N-server distribution demo; no comparison or native build."""

import argparse
from contextlib import contextmanager
import ipaddress
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

from .vectors import synthetic_face_encoding, synthetic_candidate
from .certificates import generate
from .protocol import (PROTOCOL, DEFAULT_CLIENT, RUNTIME, validate_cluster, load_cluster,
                       load_client, write_json, encode_message, decode_message)

PROJECT = Path(__file__).resolve().parents[1]


def wait_ready(endpoint, ca_file, process, timeout=10):
    context = ssl.create_default_context(cafile=str(ca_file))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("server exited during startup")
        try:
            with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=.5) as raw:
                with context.wrap_socket(raw, server_hostname=endpoint["tls_server_name"]) as connection:
                    connection.sendall(encode_message({"protocol": PROTOCOL, "operation": "health"}))
                    with connection.makefile("rb") as stream:
                        response = decode_message(stream.readline(16385))
                    if response.get("status") == "ready" and response.get("server_id") == endpoint["server_id"]:
                        return
        except OSError:
            time.sleep(.05)
    raise RuntimeError("server did not become ready")


def stop(processes):
    for process in processes:
        if process.poll() is None:
            process.terminate()
    for process in processes:
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def configuration(args):
    if args.config:
        if any(x is not None for x in (args.servers, args.base_port, args.client_port)):
            raise ValueError("--config cannot be combined with --servers/--base-port/--client-port")
        cluster = load_cluster(args.config)
        source = load_client(args.client_config or DEFAULT_CLIENT, cluster)
    else:
        if args.client_config:
            raise ValueError("--client-config requires --config")
        count = 3 if args.servers is None else args.servers
        base = 28000 if args.base_port is None else args.base_port
        if count < 2 or not 1 <= base <= 65536-count:
            raise ValueError("at least two servers and a valid consecutive TCP port range are required")
        cluster = validate_cluster({"schema": "bio-vector-cluster/v1", "server_count": count,
            "servers": [dict(server_id="bio-{:03d}".format(i), server_index=i,
                             host="127.0.0.1", listen_host="127.0.0.1", port=base+i-1,
                             tls_server_name="bio-{:03d}.example.test".format(i)) for i in range(1, count+1)]})
        port = 29000 if args.client_port is None else args.client_port
        from .protocol import address
        address("127.0.0.1", port)
        source = {"host": "127.0.0.1", "port": port}
    # This supervisor launches local subprocesses, never remote nodes.
    for node in cluster["servers"]:
        if (not ipaddress.ip_address(node["host"]).is_loopback
                or (node["listen_host"] != "0.0.0.0" and not ipaddress.ip_address(node["listen_host"]).is_loopback)):
            raise ValueError("one-click startup supports loopback addresses only; start remote servers manually")
    if not ipaddress.ip_address(source["host"]).is_loopback:
        raise ValueError("one-click startup requires a loopback client source IP")
    return cluster, {"schema": "bio-vector-client/v1", **source}


def check_ports(cluster, source):
    # Hold every reservation together to detect conflicts, including wildcard binds.
    # Sockets are released before spawning; bind failures after this check still fail safely.
    reservations = []
    try:
        for endpoint in [*cluster["servers"], source]:
            host, port = endpoint.get("listen_host", endpoint["host"]), endpoint["port"]
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reservations.append(listener)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((host, port))
                listener.listen(1)
            except OSError as exc:
                raise ValueError("端口不可用 {}:{}；请停止已有进程或调整配置".format(host, port)) from exc
    finally:
        for listener in reservations:
            listener.close()


@contextmanager
def run_directory(args):
    if args.output_dir:
        root = args.output_dir.resolve()
        # Never overwrite certificates, credentials, logs or stored shares from another run.
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
        yield root
    elif args.keep_data or args.keep_running:
        runs = RUNTIME / "runs"
        runs.mkdir(parents=True, exist_ok=True, mode=0o700)
        yield Path(tempfile.mkdtemp(prefix="run-", dir=str(runs)))
    else:
        with tempfile.TemporaryDirectory(prefix="biometric-distribution-") as temporary:
            yield Path(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description="One-click local biometric registration/authentication distribution (NO comparison)")
    parser.add_argument("--servers", type=int, help="generated cluster size (default: 3)")
    parser.add_argument("--base-port", type=int, help="generated server port base (default: 28000)")
    parser.add_argument("--client-port", type=int, help="generated client source port (default: 29000)")
    parser.add_argument("--config", type=Path, help="use an existing loopback server configuration")
    parser.add_argument("--client-config", type=Path, help="client configuration used with --config")
    parser.add_argument("--keep-data", action="store_true", help="retain data under biometric_auth/runtime/runs")
    parser.add_argument("--output-dir", type=Path, help="retain data in a NEW directory; existing directories are refused")
    parser.add_argument("--keep-running", action="store_true", help="retain data and serve after submission until Ctrl+C")
    parser.add_argument("--hide-sensitive", action="store_true", help="hide vector/share values in both client output and server logs")
    args = parser.parse_args(argv)
    try:
        cluster, source = configuration(args)
        check_ports(cluster, source)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    def terminate(signum, frame):
        raise KeyboardInterrupt()
    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        with run_directory(args) as root:
            if args.keep_data or args.output_dir or args.keep_running:
                print("生物实验数据保留于：{}".format(root), flush=True)
            return run(cluster, source, root, args.keep_running, args.hide_sensitive)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print("生物一键启动失败：{}".format(exc), file=sys.stderr)
        return 2
    finally:
        signal.signal(signal.SIGTERM, previous)


def run(cluster, source, root, keep_running=False, hide_sensitive=False):
    processes, logs = [], []
    display_args = ["--hide-sensitive"] if hide_sensitive else []
    try:
        write_json(root / "cluster.json", cluster)
        write_json(root / "client.json", source)
        generate(cluster, root / "certs")
        for endpoint in cluster["servers"]:
            node = endpoint["server_id"]
            log = (root / (node + ".log")).open("wb")
            logs.append(log)
            process = subprocess.Popen([sys.executable, "-m", "biometric_auth.server", "--config", str(root / "cluster.json"),
                "--server-id", node, "--state-dir", str(root / node), "--cert-file", str(root / "certs" / (node + ".pem")),
                "--key-file", str(root / "certs" / (node + ".key"))] + display_args, cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
            processes.append(process)
            wait_ready(endpoint, root / "certs/ca.pem", process)
        # Deliberately different synthetic candidates: no acceptance claim is possible yet.
        registered = synthetic_face_encoding()
        write_json(root / "registered.json", registered)
        write_json(root / "candidate.json", synthetic_candidate(registered, "far"))
        for operation, filename in (("enroll", "registered.json"), ("authenticate", "candidate.json")):
            subprocess.run([sys.executable, "-m", "biometric_auth.client", operation,
                "--config", str(root / "cluster.json"), "--client-config", str(root / "client.json"),
                "--ca-file", str(root / "certs/ca.pem"), "--vector-file", str(root / filename),
                "--receipt-file", str(root / "receipt.json"), "--username", "alice", "--credential-id", "bio_1"] + display_args,
                cwd=PROJECT, check=True)
        if keep_running:
            print("注册与认证分发已完成；服务器持续运行，按 Ctrl+C 停止本次启动的全部服务器。", flush=True)
            while True:
                if any(process.poll() is not None for process in processes):
                    raise RuntimeError("a server exited unexpectedly")
                time.sleep(.2)
    except KeyboardInterrupt:
        print("已停止本次生物认证服务器。", flush=True)
        return 130
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print("生物分发演示失败：{}".format(exc), file=sys.stderr)
        for node in cluster["servers"]:
            log_path = root / (node["server_id"] + ".log")
            if log_path.exists():
                print(log_path.read_text(errors="replace"), file=sys.stderr)
        return 2
    finally:
        stop(processes)
        for log in logs:
            log.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
