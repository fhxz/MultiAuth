"""Create isolated, short-lived HTTPS gateway test credentials using OpenSSL."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

DEFAULT_DIRECTORY = Path(__file__).resolve().parent / "runtime/certs"
DEFAULT_SERVER_NAME = "sms-gateway.example.test"


def validate_name(value):
    if (not isinstance(value, str) or len(value) > 253 or
            any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in value.split(".")) or value.replace(".", "").isdigit()):
        raise ValueError("server-name must be a lowercase ASCII DNS identity")
    return value


def generate(output, server_name=DEFAULT_SERVER_NAME):
    """Output directory must be NEW; never remove or overwrite previous runs."""
    validate_name(server_name)
    output = Path(output).resolve()
    output.mkdir(parents=True, mode=0o700, exist_ok=False)

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
            "-keyout", output / "ca.key", "-out", output / "ca.pem",
            "-subj", "/CN=local-sms-gateway-test-ca",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (output / "ca.key").chmod(0o600)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-keyout", output / "server.key", "-out", output / "server.csr",
            "-subj", "/CN=" + server_name)
    (output / "server.key").chmod(0o600)
    extensions = output / "server.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\n"
                          "subjectAltName=DNS:" + server_name + "\n", encoding="ascii")
    openssl("x509", "-req", "-sha256", "-days", "2", "-in", output / "server.csr",
            "-CA", output / "ca.pem", "-CAkey", output / "ca.key", "-CAcreateserial",
            "-extfile", extensions, "-out", output / "server.pem")
    # This key authenticates the MOCK API only. Never print it or reuse it elsewhere.
    fd = os.open(str(output / "api-key.txt"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(secrets.token_urlsafe(32) + "\n")
    metadata = dict(service="mock-sms-gateway", server_name=server_name, validity_days=2,
                    ca_file=str(output / "ca.pem"), cert_file=str(output / "server.pem"),
                    key_file=str(output / "server.key"), api_key_file=str(output / "api-key.txt"))
    (output / "gateway.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate TEST gateway certificates and mock API key (2 days)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_DIRECTORY)
    parser.add_argument("--server-name", default=DEFAULT_SERVER_NAME)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(generate(args.output_dir, args.server_name), indent=2))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("test credential generation failed: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
