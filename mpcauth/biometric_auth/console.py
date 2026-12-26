"""Experiment output: full vectors/shares and millisecond stage timings."""

import base64
from datetime import datetime
import time
import threading

from .vectors import DIMENSION, unpack_share

_lock = threading.Lock()


def emit(*lines):
    with _lock:
        print("\n".join(lines), flush=True)


def now():
    return datetime.now().astimezone().isoformat(timespec="milliseconds")


def vector_lines(title, values):
    """Four exact values per line, numbered 1..128; never truncate or cast to float."""
    if len(values) != DIMENSION:
        raise ValueError("display requires exactly 128 components")
    return [title] + ["  [{:03d}-{:03d}] {}".format(
        index+1, index+4, ", ".join(str(value) for value in values[index:index+4]))
        for index in range(0, DIMENSION, 4)]


def print_user_vector(vector, operation):
    stage = "注册" if operation == "enroll" else "认证候选"
    emit(*vector_lines("用户生物特征向量（{}，128 维，原始数值）：".format(stage), vector))


def share_lines(server_id, encoded_share, operation):
    stage = "注册" if operation == "enroll" else "认证候选"
    values = unpack_share(base64.b64decode(encoded_share, validate=True))
    return vector_lines("[{}] {}向量分片（128 维，模 p 的十进制整数）：".format(server_id, stage), values)


def print_share(server_id, encoded_share, operation):
    emit(*share_lines(server_id, encoded_share, operation))


class Phase:
    def __init__(self, operation, prefix=""):
        self.name = {"enroll": "生物注册分发", "authenticate": "生物认证分发",
                     "complete": "生物联合认证"}[operation]
        self.prefix = prefix
        self.start = time.perf_counter()
        emit("{}开始{}：{}".format(prefix, self.name, now()))

    def finish(self, error=None):
        elapsed_ms = (time.perf_counter() - self.start) * 1000
        emit("{}结束{}：{}".format(self.prefix, self.name, now()),
             "{}{}耗时：{:.3f} 毫秒".format(self.prefix, self.name, elapsed_ms))
        if error:
            emit("{}分发失败：{}".format(self.prefix, error))
