"""Public HTTP layouts; secret field formatting/equality executes in native MPC."""

from tls_smpc.contracts import LocalShare, PublicBytes, hex_digest
from tls_smpc.crypto import CryptoRequest, SMS_HTTP_REQUEST, BYTES_EQUAL
from test_services.receipt import receipt


def request_template(server_name, request_id, compact=False):
    from tls_smpc.config import dns_name
    dns_name(server_name, "server_name")
    hex_digest(request_id, "request_id")
    body = ('{"request_id":"'+request_id+'","phone_number":"').encode()+b"?"*17+b',"message":"'+b"?"*64+b'"}'
    prefix = (b"POST /v1/sms/send HTTP/1.1\r\nHost: "+server_name.encode()+b"\r\nAuthorization: Bearer ")
    wire = (prefix+b"?"*137+b"\r\nX-MPCAuth-Receipt: "+(b"compact-v1" if compact else b"v1")
        +b"\r\nContent-Type: application/json\r\nContent-Length: "+str(len(body)).encode()
        +(b"\r\n\r\n" if compact else b"\r\nConnection: close\r\n\r\n")+body)
    offsets = (len(prefix), wire.index(b"?"*17, len(prefix)+137), wire.index(b"?"*64, len(prefix)+137))
    return wire, ("%d:%d:%d" % offsets).encode()


def format_request(session, participant_id, phone_share, api_key_share, challenge_share, request_id, compact=False):
    wire, offsets = request_template(session.target.server_name, request_id, compact)
    return CryptoRequest(session.session_id, participant_id, 0, SMS_HTTP_REQUEST,
        LocalShare("sms-fields", phone_share+api_key_share+challenge_share), PublicBytes(wire), offsets, len(wire))


def receipt_check(session, participant_id, received_share, request_id):
    expected = receipt(request_id)
    if len(received_share) != len(expected):
        raise ValueError("unexpected gateway receipt size")
    return CryptoRequest(session.session_id, participant_id, 0, BYTES_EQUAL,
        LocalShare("gateway-receipt", received_share), PublicBytes(expected), output_bytes=16)
