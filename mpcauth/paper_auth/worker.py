"""Public configuration and local-process supervision for paper_auth.

The worker deliberately has no user credential inputs and never sees a hash
share.  It can create public cluster configuration and start local test nodes,
but the client sends secrets directly to each server process.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import time
from typing import Dict, List, Optional, Sequence

from .protocol import (CLUSTER_SCHEMA, ProtocolError, load_cluster, write_json_atomic,
                       validate_ipv4, validate_port)


DEFAULT_CONFIG = Path(__file__).resolve().parent / "runtime" / "cluster.json"
SUPERVISOR_SCHEMA = "paper-auth-local-supervisor/v1"


class WorkerError(RuntimeError):
    """Raised for invalid supervisor state."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def initialize(config_path: Path, server_count: int, host: str, base_port: int,
               client_host: str = "127.0.0.1", client_port: int = 26000,
               peer_base_port: int = 25200, mpc_base_port: int = 27000) -> None:
    validate_ipv4(host, "host")
    validate_ipv4(client_host, "client_host")
    validate_port(client_port, "client_port")
    if server_count < 2:
        raise WorkerError("server count must be at least 2")
    if not (1 <= base_port <= 65535 - server_count + 1):
        raise WorkerError("base port and server count are outside the TCP port range")
    if config_path.exists():
        raise WorkerError("cluster config already exists: {}".format(config_path))
    if host == "0.0.0.0" or client_host == "0.0.0.0":
        raise WorkerError("host and client-host must be concrete IPv4 addresses")
    if host == client_host and base_port <= client_port < base_port + server_count:
        raise WorkerError("client port conflicts with a server port")

    servers: List[Dict[str, object]] = []
    for index in range(1, server_count + 1):
        servers.append(
            {
                "server_id": "server-{:03d}".format(index),
                "server_index": index,
                "host": host,
                "listen_host": host,
                "port": base_port + index - 1,
                "tls_server_name": "server-{:03d}.example.test".format(index),
                "peer_control_port": peer_base_port + index - 1,
                "mpc_base_port": mpc_base_port,
            }
        )
    write_json_atomic(
        config_path,
        {
            "schema": CLUSTER_SCHEMA,
            "created_at": utc_now(),
            "server_count": server_count,
            "client": {"host": client_host, "port": client_port},
            "servers": servers,
        },
        mode=0o644,
    )
    load_cluster(config_path)


def supervisor_path(state_root: Path) -> Path:
    return state_root / "supervisor.json"


def wait_local(config_path, state_root, cert_dir, timeout=15):
    cluster = load_cluster(config_path)
    context = ssl.create_default_context(cafile=str(cert_dir / "ca.pem"))
    deadline = time.monotonic() + timeout
    for endpoint in cluster["servers"]:
        while True:
            if any(not node["alive"] for node in status_local(state_root)["processes"]):
                raise WorkerError("a node exited during startup; inspect server-state/logs")
            try:
                with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=.5) as raw:
                    with context.wrap_socket(raw, server_hostname=endpoint["tls_server_name"]) as connection:
                        connection.sendall(b'{}\n')
                        if not connection.recv(4096):
                            raise OSError("empty readiness response")
                break
            except (OSError, ssl.SSLError):
                if time.monotonic() >= deadline:
                    raise WorkerError("nodes did not become ready; inspect server-state/logs")
                time.sleep(.05)
    return {"status": "ready", "server_count": cluster["server_count"]}


def start_local(config_path: Path, cert_dir: Path, state_root: Path, mpc_binary=None) -> Dict[str, object]:
    cluster = load_cluster(config_path)
    control_path = supervisor_path(state_root)
    if control_path.exists():
        raise WorkerError("local nodes are already recorded at {}".format(control_path))

    state_root.mkdir(parents=True, exist_ok=True)
    logs_dir = state_root / "logs"
    logs_dir.mkdir(exist_ok=True)
    processes = []
    for endpoint in cluster["servers"]:
        server_id = endpoint["server_id"]
        cert_file = cert_dir / (server_id + ".pem")
        key_file = cert_dir / (server_id + ".key")
        if not cert_file.is_file() or not key_file.is_file():
            raise WorkerError("missing certificate or key for {}".format(server_id))

        log_path = logs_dir / (server_id + ".log")
        log_handle = log_path.open("ab")
        command = [
            sys.executable,
            "-m",
            "paper_auth.server",
            "--config",
            str(config_path.resolve()),
            "--server-id",
            server_id,
            "--state-dir",
            str((state_root / server_id).resolve()),
            "--cert-file",
            str(cert_file.resolve()),
            "--key-file",
            str(key_file.resolve()),
        ]
        if mpc_binary is not None:
            command += ["--mpc-binary", str(mpc_binary.resolve())]
        try:
            process = subprocess.Popen(command, stdout=log_handle, stderr=subprocess.STDOUT)
        finally:
            log_handle.close()
        processes.append({"server_id": server_id, "pid": process.pid, "log": str(log_path)})

    result: Dict[str, object] = {
        "schema": SUPERVISOR_SCHEMA,
        "created_at": utc_now(),
        "config": str(config_path.resolve()),
        "processes": processes,
    }
    write_json_atomic(control_path, result, mode=0o600)
    return result


def _read_supervisor(state_root: Path) -> Dict[str, object]:
    control_path = supervisor_path(state_root)
    if not control_path.is_file():
        raise WorkerError("no local node supervisor state at {}".format(control_path))
    try:
        content = json.loads(control_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WorkerError("cannot read local supervisor state") from exc
    if content.get("schema") != SUPERVISOR_SCHEMA:
        raise WorkerError("unsupported local supervisor state")
    return content


def status_local(state_root: Path) -> Dict[str, object]:
    control = _read_supervisor(state_root)
    processes = []
    for item in control["processes"]:
        pid = item["pid"]
        try:
            os.kill(pid, 0)
            alive = True
        except OSError:
            alive = False
        processes.append({"server_id": item["server_id"], "pid": pid, "alive": alive})
    return {"action": "local_status", "processes": processes}


def stop_local(state_root: Path) -> Dict[str, object]:
    control = _read_supervisor(state_root)
    stopped = []
    for item in control["processes"]:
        try:
            os.kill(item["pid"], signal.SIGTERM)
            stopped.append(item["server_id"])
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            raise WorkerError("cannot stop {}".format(item["server_id"])) from exc
    supervisor_path(state_root).unlink()
    return {"action": "local_stopped", "servers": stopped}


def parser() -> argparse.ArgumentParser:
    command_parser = argparse.ArgumentParser(
        description="Create public paper_auth topology and supervise local test nodes."
    )
    command_parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    commands = command_parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="create public cluster configuration")
    init.add_argument("--servers", required=True, type=int)
    init.add_argument("--host", default="127.0.0.1")
    init.add_argument("--base-port", default=25000, type=int)
    init.add_argument("--client-host", default="127.0.0.1")
    init.add_argument("--client-port", default=26000, type=int)
    init.add_argument("--peer-base-port", default=25200, type=int)
    init.add_argument("--mpc-base-port", default=27000, type=int)

    commands.add_parser("show-config", help="print validated public cluster configuration")

    start = commands.add_parser("start-local", help="start one local TLS server process per node")
    start.add_argument("--cert-dir", required=True, type=Path)
    start.add_argument("--state-root", required=True, type=Path)
    start.add_argument("--mpc-binary", type=Path)

    wait = commands.add_parser("wait-local", help="wait for every local node to accept TLS requests")
    wait.add_argument("--state-root", required=True, type=Path)
    wait.add_argument("--cert-dir", required=True, type=Path)

    status = commands.add_parser("status-local", help="show the recorded local server processes")
    status.add_argument("--state-root", required=True, type=Path)

    stop = commands.add_parser("stop-local", help="stop recorded local server processes")
    stop.add_argument("--state-root", required=True, type=Path)
    return command_parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        if arguments.command == "init":
            initialize(arguments.config, arguments.servers, arguments.host, arguments.base_port,
                       arguments.client_host, arguments.client_port, arguments.peer_base_port, arguments.mpc_base_port)
            result: Dict[str, object] = {"action": "cluster_initialized", "config": str(arguments.config)}
        elif arguments.command == "show-config":
            result = load_cluster(arguments.config)
        elif arguments.command == "start-local":
            result = start_local(arguments.config, arguments.cert_dir, arguments.state_root, arguments.mpc_binary)
        elif arguments.command == "status-local":
            result = status_local(arguments.state_root)
        elif arguments.command == "wait-local":
            result = wait_local(arguments.config, arguments.state_root, arguments.cert_dir)
        else:
            result = stop_local(arguments.state_root)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (WorkerError, ProtocolError) as exc:
        print("paper_auth worker error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
