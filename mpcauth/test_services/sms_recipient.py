"""LOCAL recipient simulator. Never import/run this on authentication nodes."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
from .sms_gateway import read_inbox


def receive(state_dir, request_id, output_file):
    if not isinstance(request_id, str) or re.fullmatch(r"[0-9a-f]{64}", request_id) is None:
        raise ValueError("invalid SMS request id")
    messages = read_inbox(state_dir, request_id)
    if len(messages) != 1 or re.fullmatch(r"[0-9a-f]{64}", messages[0]["message"]) is None:
        raise ValueError("expected exactly one high-entropy SMS challenge")
    fd = os.open(output_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as out:
        out.write(messages[0]["message"]+"\n")
    return dict(status="received", delivery="simulated", request_id=request_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local mock-SMS recipient; copies challenge to a private file")
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--output-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(receive(args.state_dir, args.request_id, args.output_file)))
        return 0
    except Exception as exc:
        print("SMS recipient failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
