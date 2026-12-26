"""Generate independent short-lived TEST certificates from this cluster config."""

import argparse
from pathlib import Path
import subprocess
import sys

from .protocol import DEFAULT_CONFIG, RUNTIME, ProtocolError, load_cluster


def generate(cluster, output):
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ProtocolError("certificate output directory must be absent or empty")
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
            "-keyout", output / "ca.key", "-out", output / "ca.pem", "-subj", "/CN=biometric-distribution-test-ca")
    (output / "ca.key").chmod(0o600)
    for node in cluster["servers"]:
        name, identity = node["server_id"], node["tls_server_name"]
        key, csr, cert = (output / (name + suffix) for suffix in (".key", ".csr", ".pem"))
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", key, "-out", csr,
                "-subj", "/CN=" + identity, "-addext", "subjectAltName=DNS:" + identity)
        key.chmod(0o600)
        openssl("x509", "-req", "-sha256", "-days", "2", "-in", csr,
                "-CA", output / "ca.pem", "-CAkey", output / "ca.key", "-CAcreateserial",
                "-out", cert, "-copy_extensions", "copy")
        csr.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Create TEST certificates (2 days, no overwrites)")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--output", type=Path, default=RUNTIME / "certs")
    args = parser.parse_args(argv)
    try:
        generate(load_cluster(args.config), args.output)
        print("已生成独立生物认证测试证书：{}（有效期 2 天）".format(args.output))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("测试证书生成失败：{}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
