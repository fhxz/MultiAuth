"""Vector registration, candidate submission and optional joint authentication."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from decimal import Decimal
import json
from pathlib import Path
import secrets
import socket
import ssl
import sys
import time

from .mpc_timing import summarize_timings

from .console import Phase, emit, print_user_vector, print_share
from .protocol import (DEFAULT_CONFIG, DEFAULT_CLIENT, RUNTIME, PROTOCOL, MAX_MESSAGE_BYTES,
                       ProtocolError, load_cluster, load_client, load_json, write_json, identifier,
                       cluster_id, encode_message, decode_message)
from .vectors import PROFILE, synthetic_face_encoding, encode_vector, split_vector, pack_share


def load_vector(path):
    try:
        vector = json.loads(Path(path).read_text(encoding="utf-8"), parse_float=Decimal)
    except (ValueError, OSError) as exc:
        raise ProtocolError("cannot read vector JSON array: {}".format(path)) from exc
    encode_vector(vector)
    return vector


def generate_vector(path):
    if Path(path).exists():
        raise ProtocolError("vector file already exists; refusing to overwrite")
    write_json(path, synthetic_face_encoding())


def prepare_messages(operation, cluster, username, credential_id, vector, enrollment_id=None, round_id=None):
    if operation not in ("enroll", "authenticate"):
        raise ProtocolError("unsupported operation")
    identifier(username, "username")
    identifier(credential_id, "credential_id")
    if operation == "enroll" and enrollment_id is None:
        enrollment_id = "enroll_" + secrets.token_hex(16)
    identifier(enrollment_id, "enrollment_id")
    if operation == "authenticate":
        round_id = round_id or "round_" + secrets.token_hex(16)
        identifier(round_id, "round_id")
    shares = split_vector(encode_vector(vector), cluster["server_count"])
    messages = []
    for endpoint, share in zip(cluster["servers"], shares):
        message = dict(protocol=PROTOCOL, operation=operation, username=username, credential_id=credential_id,
                       enrollment_id=enrollment_id, cluster_id=cluster_id(cluster), encoding=dict(PROFILE),
                       server_id=endpoint["server_id"], server_index=endpoint["server_index"],
                       share_b64=base64.b64encode(pack_share(share)).decode())
        if operation == "authenticate":
            message["round_id"] = round_id
        messages.append(message)
    return messages


def request_server(endpoint, context, message, source, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.settimeout(timeout)
        raw.bind((source["host"], source["port"]))
        raw.connect((endpoint["host"], endpoint["port"]))
        with context.wrap_socket(raw, server_hostname=endpoint["tls_server_name"]) as connection:
            connection.sendall(encode_message(message))
            with connection.makefile("rb") as stream:
                response = decode_message(stream.readline(MAX_MESSAGE_BYTES+1))
    if response.get("protocol") != PROTOCOL or response.get("ok") is not True:
        raise ProtocolError(str(response.get("error", "invalid server response")))
    for field in ("operation", "username", "credential_id", "enrollment_id", "cluster_id", "server_id", "server_index"):
        if response.get(field) != message[field]:
            raise ProtocolError("response does not match request: " + field)
    allowed = ("enrolled", "replaced", "already_enrolled")
    if message["operation"] == "authenticate":
        allowed = ("pending_comparison", "already_pending")
        if response.get("round_id") != message["round_id"] or "accepted" not in response or response["accepted"] is not None:
            raise ProtocolError("invalid candidate acknowledgement: no authentication verdict is allowed yet")
    if message["operation"] == "complete":
        allowed = ("completed",)
        if response.get("round_id") != message["round_id"] or type(response.get("accepted")) is not bool:
            raise ProtocolError("invalid final authentication verdict")
        identifier(response.get("job_id"), "job_id")
    if response.get("status") not in allowed or response.get("dimension") != 128:
        raise ProtocolError("unexpected storage acknowledgement")
    return response


def distribute(cluster, source, ca_file, messages, timeout=10):
    if len(messages) != cluster["server_count"]:
        raise ProtocolError("message count does not match cluster")
    context = ssl.create_default_context(cafile=str(ca_file))
    results, errors = [None]*len(messages), []
    with ThreadPoolExecutor(max_workers=len(messages)) as pool:
        futures = {pool.submit(request_server, endpoint, context, message, source, timeout): index
                   for index, (endpoint, message) in enumerate(zip(cluster["servers"], messages))}
        for future in as_completed(futures):
            index = futures[future]
            try:
                results[index] = future.result()
            except (ValueError, OSError) as exc:
                errors.append("{}: {}".format(cluster["servers"][index]["server_id"], exc))
    if errors:
        acknowledged = [cluster["servers"][i]["server_id"] for i, result in enumerate(results) if result]
        raise ProtocolError("distribution incomplete; stored at {}; failures: {}. No rollback; re-enroll all nodes if registration was partial".format(
            acknowledged, "; ".join(errors)))
    return results


def complete_round(cluster, source, ca_file, messages, timeout):
    fields = ("protocol", "username", "credential_id", "enrollment_id", "round_id",
              "cluster_id", "server_id", "server_index")
    requests = [dict(operation="complete", **{k: msg[k] for k in fields}) for msg in messages]
    results = distribute(cluster, source, ca_file, requests, timeout)
    if len({(r["job_id"], r["accepted"]) for r in results}) != 1:
        raise ProtocolError("nodes disagree on the MPC task or verdict")
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="128D biometric registration and optional MPC verdict")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-vector", help="create a synthetic 128D JSON array")
    generate.add_argument("--output", type=Path, default=RUNTIME / "vector.json")
    show = commands.add_parser("show-network")
    show.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    show.add_argument("--client-config", type=Path, default=DEFAULT_CLIENT)
    for operation in ("enroll", "authenticate"):
        command = commands.add_parser(operation)
        command.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
        command.add_argument("--client-config", type=Path, default=DEFAULT_CLIENT)
        command.add_argument("--ca-file", type=Path, default=RUNTIME / "certs/ca.pem")
        command.add_argument("--vector-file", type=Path, default=RUNTIME / "vector.json")
        command.add_argument("--receipt-file", type=Path)
        command.add_argument("--metrics-file", type=Path)
        if operation == "authenticate":
            command.add_argument("--round-id", help="public identifier of a reserved preprocessing batch")
            command.add_argument("--wait-verdict", action="store_true")
            command.add_argument("--submission-file", type=Path,
                                 help="write public authentication submission metadata to a NEW file")
        command.add_argument("--username", required=True)
        command.add_argument("--credential-id", required=True)
        command.add_argument("--timeout", type=float)
        display = command.add_mutually_exclusive_group()
        display.add_argument("--show-shares", action="store_true", dest="show_shares",
                             help="show full input and shares (default; synthetic experiments only)")
        display.add_argument("--hide-sensitive", action="store_false", dest="show_shares",
                             help="hide input vector and share values")
        command.set_defaults(show_shares=True)
    args = parser.parse_args(argv)
    measured_operation = "complete" if getattr(args, "wait_verdict", False) else args.command
    phase = Phase(measured_operation) if args.command in ("enroll", "authenticate") else None
    failure = None
    try:
        if args.command == "generate-vector":
            generate_vector(args.output)
            emit("已生成实验用 128 维向量：{}".format(args.output))
            return 0
        cluster = load_cluster(args.config)
        source = load_client(args.client_config, cluster)
        if args.command == "show-network":
            print(json.dumps(dict(server_config=str(args.config.resolve()), client_config=str(args.client_config.resolve()),
                                  client=source, cluster=cluster, encoding=PROFILE), indent=2))
            return 0
        if args.timeout is None:
            args.timeout = 1260 if args.command == "authenticate" and args.wait_verdict else 10
        if not 0 < args.timeout < float("inf"):
            raise ProtocolError("timeout must be positive and finite")
        emit("用户 IP:端口：{}:{}".format(source["host"], source["port"] or "系统分配"))
        for node in cluster["servers"]:
            emit("[{}] 生物服务器 IP:端口：{}:{}".format(node["server_id"], node["host"], node["port"]))
        start = time.perf_counter()
        receipt_path = args.receipt_file or Path(str(args.vector_file) + ".registration.json")
        enrollment_id = None
        if args.command == "authenticate":
            receipt = load_json(receipt_path)
            if (not isinstance(receipt, dict) or receipt.get("schema") != "bio-vector-receipt/v1"
                    or receipt.get("username") != args.username or receipt.get("credential_id") != args.credential_id
                    or receipt.get("cluster_id") != cluster_id(cluster) or receipt.get("encoding") != PROFILE):
                raise ProtocolError("registration receipt does not match user/credential/cluster/encoding")
            enrollment_id = receipt.get("enrollment_id")
        vector = load_vector(args.vector_file)
        if args.show_shares:
            print_user_vector(vector, args.command)
        messages = prepare_messages(args.command, cluster, args.username, args.credential_id,
                                    vector, enrollment_id, getattr(args, "round_id", None))
        if args.command == "authenticate":
            submission_path = args.submission_file or receipt_path.with_name(
                receipt_path.name + "." + messages[0]["round_id"] + ".submission.json")
            if submission_path.exists():
                raise ProtocolError("submission file already exists; select a new file")
        responses = distribute(cluster, source, args.ca_file, messages, args.timeout)
        metrics = {}
        if args.command == "enroll":
            metrics["registration_ms"] = (time.perf_counter() - start) * 1000
            write_json(receipt_path, dict(schema="bio-vector-receipt/v1", username=args.username,
                credential_id=args.credential_id, enrollment_id=messages[0]["enrollment_id"],
                cluster_id=cluster_id(cluster), encoding=PROFILE))
        else:
            write_json(submission_path, dict(schema="bio-vector-submission/v1",
                **{k: messages[0][k] for k in ("username", "credential_id", "enrollment_id", "round_id")},
                cluster_id=cluster_id(cluster), encoding=PROFILE,
                acknowledged_servers=[s["server_id"] for s in cluster["servers"]]), overwrite=False)
            emit("认证任务回执（公开元数据）：{}".format(submission_path))
        if args.command == "authenticate" and args.wait_verdict:
            verdicts = complete_round(cluster, source, args.ca_file, messages, args.timeout)
            metrics["authentication_ms"] = (time.perf_counter() - start) * 1000
            timing = summarize_timings(verdicts)
            metrics.update(accepted=verdicts[0]["accepted"], offline_ms=timing.get("offline_ms"),
                           online_ms=timing.get("online_ms"), server_traffic_mb=timing.get("server_traffic_mb"))
        for message, response in zip(messages, responses):
            emit("[{}] 秘密共享：128 维，已收到存储确认".format(response["server_id"]))
            if args.show_shares:
                print_share(response["server_id"], message["share_b64"], args.command)
        if args.metrics_file:
            write_json(args.metrics_file, metrics)
        if args.command == "authenticate" and args.wait_verdict:
            emit("联合认证结果：" + ("通过" if metrics["accepted"] else "拒绝"))
        elif args.command == "authenticate":
            emit("认证状态：待联合比较（仅完成分发与存储，尚无认证结果）")
        return 0
    except (ValueError, OSError) as exc:
        failure = str(exc)
        if phase is None:
            print("错误：{}".format(exc), file=sys.stderr)
        return 2
    finally:
        if phase:
            phase.finish(failure)


if __name__ == "__main__":
    raise SystemExit(main())
