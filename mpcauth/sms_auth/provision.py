"""Trusted OFFLINE experiment setup. Never run this dealer on an auth node."""

import argparse
from pathlib import Path
import re
import secrets
import shutil
import sys

from test_services.certificates import generate, DEFAULT_SERVER_NAME
from test_services.sms_gateway import load_api_key
from tls_smpc.config import identifier, load_cluster, local_cluster
from tls_smpc.contracts import Target
from tls_smpc.coordination.demo import prepare as prepare_tls
from tls_smpc.handshake.policy import RECORD_PROFILE
from tls_smpc.key_exchange_demo import openssl
from tls_smpc.native_backend import write_new_json
from tls_smpc.native_transport import make_port_map
from .config import CLIENT_NAME, Deployment
from .storage import API_KEY_BYTES, ENCODING, PHONE_BYTES


def split(value, width, parties):
    """Fixed-width XOR shares, including the secret ASCII length octet."""
    raw = value.encode("ascii")
    if not 1 <= len(raw) < width <= 256 or parties < 2:
        raise ValueError("invalid fixed-width secret")
    last = bytearray(bytes([len(raw)]) + raw + bytes(width-1-len(raw)))
    parts = [secrets.token_bytes(width) for _ in range(parties-1)]
    for part in parts:
        for i, byte in enumerate(part):
            last[i] ^= byte
    return (*parts, bytes(last))


def client_credentials(root, peer_ca):
    issuer, client = root/"client-issuer", root/"client"
    issuer.mkdir(mode=0o700)
    client.mkdir(mode=0o700)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
        "-keyout", issuer/"ca.key", "-out", issuer/"ca.pem", "-subj", "/CN=sms-experiment-client-ca",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (issuer/"ca.key").chmod(0o600)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", client/"client.key",
        "-out", issuer/"client.csr", "-subj", "/CN="+CLIENT_NAME)
    (client/"client.key").chmod(0o600)
    (issuer/"client.ext").write_text("basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:"+CLIENT_NAME+"\n")
    openssl("x509", "-req", "-sha256", "-days", "2", "-in", issuer/"client.csr",
        "-CA", issuer/"ca.pem", "-CAkey", issuer/"ca.key", "-CAcreateserial",
        "-extfile", issuer/"client.ext", "-out", client/"client.pem")
    shutil.copyfile(peer_ca, client/"peer-ca.pem")
    write_new_json(client/"client.json", dict(schema="sms-auth-client/v1", deployment_file="deployment.json",
        peer_ca_file="peer-ca.pem", cert_file="client.pem", key_file="client.key"))
    return issuer/"ca.pem"


def prepare(root, username, phone, cluster, service_base_port=46000, emp_base_port=35000,
            gateway_host="127.0.0.1", gateway_port=34443, timeout=600, defer_registration=False):
    identifier(username, "username")
    if not isinstance(phone, str) or re.fullmatch(r"\+[1-9][0-9]{6,14}", phone) is None:
        raise ValueError("phone file must contain one E.164 number")
    target = Target(gateway_host, gateway_port, DEFAULT_SERVER_NAME, "direct_tls", RECORD_PROFILE)
    deployment = Deployment(secrets.token_hex(32), cluster,
        tuple(service_base_port+i for i in range(cluster.party_count)), target, "gateway-api-key", timeout)
    emp = make_port_map(cluster, emp_base_port)
    deployment.validate_transport(emp)
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    generate(root/"gateway")
    prepare_tls(root/"nodes", cluster, target, root/"gateway/ca.pem", timeout)
    client_ca = client_credentials(root, root/"nodes/issuer/ca.pem")
    phones = None if defer_registration else split(phone, PHONE_BYTES, cluster.party_count)
    keys = split(load_api_key(root/"gateway/api-key.txt"), API_KEY_BYTES, cluster.party_count)
    enrollment = secrets.token_hex(32)
    write_new_json(root/"deployment.json", deployment.to_dict())
    write_new_json(root/"client/deployment.json", deployment.to_dict())
    for i, participant in enumerate(cluster.participants):
        directory = root/"nodes"/participant.id
        write_new_json(directory/"deployment.json", deployment.to_dict())
        write_new_json(directory/"emp-transport.json", emp.to_dict())
        shutil.copyfile(client_ca, directory/"client-ca.pem")
        store = directory/"sms-state"
        for folder in (store, store/"profiles", store/"credentials"):
            folder.mkdir(mode=0o700)
        common = dict(deployment_digest=deployment.binding, participant_id=participant.id,
            credential_id=deployment.credential_id, encoding=ENCODING)
        if not defer_registration:
            write_new_json(store/"profiles"/(username+".json"), dict(common, schema="sms-auth-profile/v1",
                username=username, enrollment_id=enrollment, phone_share=phones[i].hex()))
        write_new_json(store/"credentials"/(deployment.credential_id+".json"), dict(common,
            schema="sms-auth-credential/v1", api_key_share=keys[i].hex()))
        write_new_json(directory/"sms-node.json", dict(schema="sms-auth-node/v1",
            deployment_file="deployment.json", tls_node_file="node.json", emp_transport_file="emp-transport.json",
            mascot_transport_file="mascot-transport.json", mascot_credentials_dir="mascot-credentials",
            store_dir="sms-state", client_ca_file="client-ca.pem"))
    return deployment


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline SMS experiment dealer; contains all secrets during setup")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--username", required=True)
    parser.add_argument("--phone-file", type=Path)
    parser.add_argument("--defer-registration", action="store_true", help="initialize infrastructure without any user profile")
    cluster = parser.add_mutually_exclusive_group()
    cluster.add_argument("--parties", type=int, default=3)
    cluster.add_argument("--cluster-file", type=Path)
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--service-base-port", type=int, default=46000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--gateway-host", default="127.0.0.1")
    parser.add_argument("--gateway-port", type=int, default=34443)
    parser.add_argument("--timeout", type=float, default=600)
    args = parser.parse_args(argv)
    try:
        if args.defer_registration:
            phone = "+12025550123"  # unused validation placeholder; no phone shares are created
        else:
            if args.phone_file is None:
                raise ValueError("phone-file is required unless registration is deferred")
            with args.phone_file.open(encoding="ascii") as source:
                phone = source.read(128).strip()
        deployment = prepare(args.output_dir, args.username, phone,
            load_cluster(args.cluster_file) if args.cluster_file else local_cluster(args.parties, args.base_port),
            args.service_base_port, args.emp_base_port, args.gateway_host, args.gateway_port, args.timeout,
            defer_registration=args.defer_registration)
        print("Prepared {} isolated node bundles in {}".format(deployment.cluster.party_count, args.output_dir.resolve()))
        print("Experiment provisioning only; phone ownership and SMS authentication remain unverified.")
        return 0
    except Exception as exc:
        print("SMS provisioning failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
