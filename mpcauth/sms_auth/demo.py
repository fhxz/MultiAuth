"""Launch isolated gateway/node processes and exercise the public client CLI."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from test_services.demo import stop, wait_address
from tls_smpc.config import local_cluster
from tls_smpc.key_exchange_demo import default_spdz_home
from .provision import prepare

PROJECT = Path(__file__).resolve().parents[1]


def wait_node(process, log_path, timeout=15):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("SMS node exited before listening; inspect its log")
        lines = log_path.read_text().splitlines()
        if lines:
            first = json.loads(lines[0])
            if first.get("service") == "sms-auth-node" and first.get("status") == "listening":
                return
        time.sleep(0.02)
    raise TimeoutError("SMS node startup timed out")


def main(argv=None):
    parser = argparse.ArgumentParser(description="SMS experiment demo using an independent simulated gateway")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--service-base-port", type=int, default=46000)
    parser.add_argument("--gateway-port", type=int, default=34443)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--probe-tls", action="store_true", help="also run real N-party MPC and TLS; requires native binaries")
    action.add_argument("--begin-challenge", action="store_true", help="generate shared challenge and private node responses using real MPC")
    action.add_argument("--authenticate", action="store_true", help="full simulated SMS authentication with a separate recipient/client")
    args = parser.parse_args(argv)
    temporary, processes, logs = None, [], []
    try:
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="sms-auth-demo-")
            root = Path(temporary.name)/"demo"
        else:
            root = args.output_dir.resolve()
        deployment = prepare(root, "alice", "+12025550123", local_cluster(args.parties, args.base_port),
            args.service_base_port, args.emp_base_port, gateway_port=args.gateway_port, timeout=args.timeout)
        def launch(command, log_path):
            log = log_path.open("w"); logs.append(log)
            process = subprocess.Popen([sys.executable, "-m", *map(str, command)], cwd=PROJECT,
                stdout=log, stderr=subprocess.STDOUT)
            processes.append(process)
            return process
        gateway = root/"gateway"
        if not args.begin_challenge:
            process = launch(["test_services.sms_gateway", "serve", "--port", args.gateway_port,
                "--cert-file", gateway/"server.pem", "--key-file", gateway/"server.key",
                "--api-key-file", gateway/"api-key.txt", "--state-dir", root/"gateway-state",
                "--handshake-timeout", args.timeout, "--request-timeout", args.timeout], root/"gateway.log")
            wait_address(process, root/"gateway.log")
        for participant in deployment.cluster.participants:
            log_path = root/(participant.id+".log")
            process = launch(["sms_auth.server", "--config", root/"nodes"/participant.id/"sms-node.json",
                "--spdz-home", args.spdz_home], log_path)
            wait_node(process, log_path)
        client_args = ["--config", str(root/"client/client.json"), "--username", "alice"]
        if args.authenticate:
            sent = subprocess.run([sys.executable, "-m", "sms_auth.client", "send-challenge", *client_args], cwd=PROJECT,
                check=True, capture_output=True, text=True, timeout=2*args.timeout+60)
            delivery = json.loads(sent.stdout)
            recipient = root/"recipient"; recipient.mkdir(mode=0o700)
            subprocess.run([sys.executable, "-m", "test_services.sms_recipient", "--state-dir", str(root/"gateway-state"),
                "--request-id", delivery["nodes"][0]["details"]["delivery"]["request_id"],
                "--output-file", str(recipient/"challenge.txt")], cwd=PROJECT, check=True, capture_output=True, timeout=10)
            subprocess.run([sys.executable, "-m", "sms_auth.client", "respond", *client_args,
                "--round-id", delivery["round_id"], "--challenge-file", str(recipient/"challenge.txt")],
                cwd=PROJECT, check=True, timeout=args.timeout+60)
        else:
            operation = "begin-challenge" if args.begin_challenge else "probe-tls" if args.probe_tls else "inspect"
            subprocess.run([sys.executable, "-m", "sms_auth.client", operation, *client_args], cwd=PROJECT,
                check=True, timeout=args.timeout+60)
        if args.output_dir:
            print("Experiment artifacts: " + str(root))
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS experiment demo failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    finally:
        for process in reversed(processes):
            stop(process)
        for log in logs:
            log.close()
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
