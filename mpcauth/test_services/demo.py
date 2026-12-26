"""One-shot, isolated demo: gateway subprocess + ordinary HTTPS client."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .certificates import DEFAULT_SERVER_NAME, generate
from .sms_gateway import https_request, load_api_key, read_inbox

PROJECT = Path(__file__).resolve().parents[1]


def wait_address(process, log_path, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("mock gateway exited before becoming ready; inspect its log")
        lines = log_path.read_text(encoding="utf-8").splitlines()
        if lines:
            try:
                value = json.loads(lines[0])
                if value.get("service") == "mock-sms-gateway" and value.get("status") == "listening":
                    return value["host"], value["port"]
            except ValueError:
                pass
        time.sleep(0.02)
    raise RuntimeError("mock gateway startup timed out")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main():
    try:
        with tempfile.TemporaryDirectory(prefix="sms-gateway-demo-") as temporary:
            root = Path(temporary)
            certs, state = root / "certs", root / "state"
            generate(certs)
            log_path = root / "gateway.log"
            with log_path.open("w", encoding="utf-8") as log:
                process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
                    "--port", "0", "--cert-file", str(certs / "server.pem"),
                    "--key-file", str(certs / "server.key"), "--api-key-file", str(certs / "api-key.txt"),
                    "--state-dir", str(state)], cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
                try:
                    host, port = wait_address(process, log_path)
                    message = dict(request_id="demo-001", phone_number="+12025550123",
                                   message="Synthetic challenge: 0123456789abcdef0123456789abcdef")
                    headers = {"Authorization": "Bearer " + load_api_key(certs / "api-key.txt"),
                               "Content-Type": "application/json"}
                    first_status, first = https_request(host, port, DEFAULT_SERVER_NAME, certs / "ca.pem",
                        "POST", "/v1/sms/send", json.dumps(message).encode(), headers, tls12=True)
                    second_status, second = https_request(host, port, DEFAULT_SERVER_NAME, certs / "ca.pem",
                        "POST", "/v1/sms/send", json.dumps(message).encode(), headers)
                    received = read_inbox(state, message["request_id"])
                    if (first_status != 201 or second_status != 200 or not second.get("duplicate")
                            or first.get("message_id") != second.get("message_id") or len(received) != 1
                            or received[0]["message"] != message["message"]):
                        raise RuntimeError("mock gateway demonstration did not satisfy its checks")
                    print("本地 HTTPS 短信网关：{}:{}（独立进程）".format(host, port))
                    print("首次提交：HTTP 201；相同请求重试：HTTP 200，复用原消息编号。")
                    print("模拟收件箱（仅合成测试内容）：")
                    print(json.dumps(received, ensure_ascii=False, indent=2))
                    print("演示通过：普通 HTTPS 网关联调；未运行 TLS-in-SMPC，未发送真实短信。")
                finally:
                    stop(process)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print("SMS gateway demo failed: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
