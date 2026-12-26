"""Compact experiment output. Share values are sensitive: do not use in production."""

import base64
from datetime import datetime
import threading
import time


_output_lock = threading.Lock()


def emit(*lines):
    with _output_lock:
        print("\n".join(lines), flush=True)


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


class PhaseLog:
    def __init__(self, operation, prefix=""):
        self.name = "注册" if operation == "enroll" else "认证"
        self.prefix = prefix
        self.elapsed_ms = None
        self.ended = None
        self.started = time.perf_counter()
        emit("{}开始{}：{}".format(prefix, self.name, timestamp()))

    def stop(self):
        if self.elapsed_ms is None:
            self.elapsed_ms = (time.perf_counter() - self.started) * 1000
            self.ended = timestamp()

    def finish(self, status="completed", error=None):
        self.stop()
        suffix = "（失败：{}）".format(error) if error and self.name == "注册" else ""
        label = self.prefix + self.name + "耗时" if self.prefix else "用户" + self.name + "等待时间"
        lines = [f"{self.prefix}结束{self.name}：{self.ended}{suffix}", f"{label}：{self.elapsed_ms:.3f} 毫秒"]
        if self.name == "认证":
            result = {"accepted": "通过", "rejected": "不通过", "aborted": "中止"}.get(status, "中止")
            if error:
                result += "（{}）".format(error)
            lines.append("{}认证结果：{}".format(self.prefix, result))
        emit(*lines)


def print_shares(server_id, record, stage):
    question = base64.b64decode(record["question_hash_share_b64"], validate=True).hex()
    answer = base64.b64decode(record["answer_hash_share_b64"], validate=True).hex()
    emit("[{}] {}秘密共享（hex）：".format(server_id, stage),
         "  H(q) 分片：{}".format(question), "  H(a) 分片：{}".format(answer))


def print_measurements(operation, responses, count, status, registration_compute_ns=None):
    if operation == "enroll":
        elapsed = "不可用" if registration_compute_ns is None else f"{registration_compute_ns / 1e6:.3f} 毫秒"
        emit("注册离线计算时间：不适用（无独立预处理阶段）",
             f"注册在线计算时间：{elapsed}（客户端哈希与分片）")
        return
    metrics = [r.get("metrics") for r in responses]
    fields = ("offline_ns", "online_ns", "mpc_bytes", "control_bytes", "gates", "and_gates")
    complete = (status in ("accepted", "rejected") and count > 0 and len(metrics) == count
                and all(isinstance(m, dict) and all(type(m.get(k)) is int and m[k] >= 0 for k in fields)
                        for m in metrics))
    if not complete:
        emit("认证离线时间、在线时间、服务器间通信量与 MPC 电路大小：不可用（节点统计不完整）")
        return
    offline_ms = max(m["offline_ns"] for m in metrics) / 1e6
    online_ms = max(m["online_ns"] for m in metrics) / 1e6
    traffic = sum(m["mpc_bytes"] + m["control_bytes"] for m in metrics)
    sizes = {(m["gates"], m["and_gates"]) for m in metrics}
    circuit = "不可用（节点统计不一致）"
    if len(sizes) == 1:
        gates, and_gates = sizes.pop()
        circuit = f"总门数 {gates}，其中 AND 门 {and_gates}"
    emit(f"认证离线时间：{offline_ms:.3f} 毫秒", f"认证在线时间：{online_ms:.3f} 毫秒",
         f"认证服务器间通信量：{traffic / (1024 * 1024):.6f} MB（应用层）", f"MPC 电路大小：{circuit}")
