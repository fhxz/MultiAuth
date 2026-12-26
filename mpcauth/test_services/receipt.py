"""Opt-in deterministic mock-provider receipt profile, independent of MPC code."""

import re


def receipt(request_id):
    if not isinstance(request_id, str) or re.fullmatch(r"[0-9a-f]{64}", request_id) is None:
        raise ValueError("invalid experiment request id")
    body = ('{"service":"mock-sms-gateway","status":"stored","request_id":"'+request_id+'"}').encode("ascii")
    return (b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode()+b"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"+body)


def compact_receipt(request_id):
    """Fixed Content-Length frames one response on a persistent connection."""
    if not isinstance(request_id, str) or re.fullmatch(r"[0-9a-f]{64}", request_id) is None:
        raise ValueError("invalid experiment request id")
    return b"HTTP/1.1 201 Created\r\nContent-Length: 64\r\n\r\n"+request_id.encode("ascii")
