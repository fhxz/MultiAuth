"""Email experiment configuration only; no sockets, credentials or MPC are opened."""

from dataclasses import dataclass
from pathlib import Path
import re

from tls_smpc.config import ClusterConfig, digest, dns_name, fields, load_json, load_node, local_cluster
from tls_smpc.contracts import SessionRequest, Target, hex_digest
from tls_smpc.errors import ConfigurationError, ContractError
from tls_smpc.handshake.policy import RECORD_PROFILE
from tls_smpc.native_transport import EMPPortMap, make_port_map

SCHEMA = "email-auth-deployment/v1"
MAIL_SCHEMA = "email-auth-mail/v1"
NODE_SCHEMA = "email-auth-node/v1"
TEMPLATE = "email-auth-text/v1"
ADDRESS_ENCODING = "fixed-length-ascii/v1"
CHALLENGE_BYTES = RESPONSE_BYTES = 32
CHALLENGE_ENCODING = "lowercase-hex/v1"
RESPONSE_ALGORITHM = "hmac-sha256"
RESPONSE_MESSAGE_ENCODING = "participant-index-u32be/v1"
SUBJECT = b"MPCAuth verification"
BODY_PREFIX = b"MPCAuth code: "


def encode_address(value):
    """Client-side validation of the intentionally narrow experiment alphabet.

    This must never be applied to a node's random XOR share. It is not a full
    RFC mailbox parser and does not establish ownership of an address.
    """
    if not isinstance(value, str) or not value.isascii() or not 3 <= len(value) <= 254 or value.count("@") != 1:
        raise ContractError("expected a bounded ASCII mailbox")
    name, domain = value.split("@")
    if (not re.fullmatch(r"[A-Za-z0-9_+.-]{1,64}", name) or name.startswith(".")
            or name.endswith(".") or ".." in name):
        raise ContractError("unsupported mailbox local-part")
    dns_name(domain, "mailbox domain")
    if "." not in domain:
        raise ContractError("experiment mailbox requires a dotted DNS domain")
    return value.encode("ascii")


@dataclass(frozen=True)
class MailProfile:
    """Public wire shape; address length is explicitly public in this profile."""

    address_bytes: int = 18
    sender_address: str = "mpcauth@sender.example.test"
    ehlo_name: str = "sender.example.test"

    def __post_init__(self):
        if type(self.address_bytes) is not int or not 3 <= self.address_bytes <= 254:
            raise ConfigurationError("address_bytes must be an integer in 3..254")
        encode_address(self.sender_address)
        dns_name(self.ehlo_name, "ehlo_name")

    def validate_address(self, address):
        encoded = encode_address(address)
        if len(encoded) != self.address_bytes:
            raise ContractError("mailbox length differs from the public mail profile")
        return encoded

    def to_dict(self):
        return dict(schema=MAIL_SCHEMA, template=TEMPLATE, address_encoding=ADDRESS_ENCODING,
                    address_bytes=self.address_bytes, sender_address=self.sender_address,
                    ehlo_name=self.ehlo_name, challenge_bytes=CHALLENGE_BYTES,
                    challenge_encoding=CHALLENGE_ENCODING, response_bytes=RESPONSE_BYTES,
                    response_algorithm=RESPONSE_ALGORITHM, response_message_encoding=RESPONSE_MESSAGE_ENCODING)

    @classmethod
    def from_dict(cls, value):
        fields(value, ("schema", "template", "address_encoding", "address_bytes", "sender_address",
                       "ehlo_name", "challenge_bytes", "challenge_encoding", "response_bytes",
                       "response_algorithm", "response_message_encoding"), "email mail profile")
        result = cls(value["address_bytes"], value["sender_address"], value["ehlo_name"])
        if (type(value["challenge_bytes"]) is not int or type(value["response_bytes"]) is not int
                or result.to_dict() != value):
            raise ConfigurationError("unsupported email template or encoding")
        return result

    def layout(self):
        """Lengths only. Do not construct a plaintext email or generate a code."""
        head = b"From: " + self.sender_address.encode("ascii") + b"\r\nTo: "
        middle = b"\r\nSubject: " + SUBJECT + b"\r\n\r\n" + BODY_PREFIX
        message_bytes = len(head) + self.address_bytes + len(middle) + 2 * CHALLENGE_BYTES + 2
        return dict(template=TEMPLATE, address_bytes=self.address_bytes,
                    challenge_text_bytes=2 * CHALLENGE_BYTES,
                    mail_from_bytes=len(b"MAIL FROM:<>\r\n") + len(self.sender_address),
                    rcpt_to_bytes=len(b"RCPT TO:<>\r\n") + self.address_bytes,
                    data_command_bytes=len(b"DATA\r\n"), message_bytes=message_bytes,
                    data_with_terminator_bytes=message_bytes + len(b".\r\n"))


@dataclass(frozen=True)
class Deployment:
    deployment_id: str
    cluster: ClusterConfig
    target: Target
    mail: MailProfile
    emp: EMPPortMap
    timeout_seconds: float = 600

    def __post_init__(self):
        hex_digest(self.deployment_id, "deployment_id")
        if not isinstance(self.cluster, ClusterConfig) or not 2 <= self.cluster.party_count <= 16:
            raise ConfigurationError("email configuration supports 2..16 participants")
        if (not isinstance(self.target, Target) or self.target.connection_mode != "smtp_starttls"
                or self.target.tls_profile != RECORD_PROFILE):
            raise ConfigurationError("email experiment requires SMTP STARTTLS and the MFL512 TLS profile")
        if not isinstance(self.mail, MailProfile):
            raise ConfigurationError("expected an email mail profile")
        if not isinstance(self.emp, EMPPortMap) or self.emp.cluster != self.cluster:
            raise ConfigurationError("EMP map differs from the email cluster")
        occupied = {(p.host, number) for p in self.cluster.participants for number in (p.control_port, p.mpc_port)}
        occupied.update((c["host"], c["port"]) for c in self.emp.channels())
        if (self.target.host, self.target.port) in occupied:
            raise ConfigurationError("SMTP target overlaps a participant endpoint")
        session = SessionRequest(self.cluster, "email-config", "a" * 64, "b" * 64, self.target, self.timeout_seconds)
        object.__setattr__(self, "timeout_seconds", session.timeout_seconds)

    @property
    def binding(self):
        return digest(self.to_dict())

    def to_dict(self):
        return dict(schema=SCHEMA, deployment_id=self.deployment_id, cluster=self.cluster.to_dict(),
                    target=self.target.to_dict(), mail=self.mail.to_dict(), emp_transport=self.emp.to_dict(),
                    timeout_seconds=self.timeout_seconds)

    @classmethod
    def from_dict(cls, value):
        fields(value, ("schema", "deployment_id", "cluster", "target", "mail", "emp_transport", "timeout_seconds"),
               "email deployment")
        if value["schema"] != SCHEMA:
            raise ConfigurationError("unsupported email deployment schema")
        cluster = ClusterConfig.from_dict(value["cluster"])
        return cls(value["deployment_id"], cluster, Target.from_dict(value["target"]),
                   MailProfile.from_dict(value["mail"]), EMPPortMap.from_dict(value["emp_transport"], cluster),
                   value["timeout_seconds"])

    @classmethod
    def load(cls, path):
        return cls.from_dict(load_json(path))


class NodeBundle:
    """One node's configuration; paths resolve relative to its configuration file.

    Credential existence/content is intentionally NOT certified at this step.
    MASCOT paths are reserved for the later real handshake implementation.
    """

    def __init__(self, path):
        path = Path(path).resolve()
        value = load_json(path)
        names = ("deployment_file", "tls_node_file", "mascot_transport_file", "mascot_credentials_dir")
        fields(value, ("schema", *names), "email node bundle")
        if value["schema"] != NODE_SCHEMA:
            raise ConfigurationError("unsupported email node schema")
        for name in names:
            raw = value[name]
            if not isinstance(raw, str) or not raw.strip() or "\0" in raw:
                raise ConfigurationError("invalid email configuration path")
            setattr(self, name, (path.parent / raw).resolve())
        self.deployment = Deployment.load(self.deployment_file)
        self.local = load_node(self.tls_node_file, self.deployment.cluster)
        self.emp = self.deployment.emp


def local_deployment(count=3):
    """Deterministic PUBLIC example only; execution must use fresh session nonces."""
    if type(count) is not int or not 2 <= count <= 16:
        raise ConfigurationError("participant count must be an integer in 2..16")
    cluster = local_cluster(count, 41000, "local-email-experiment")
    return Deployment(digest(dict(example="email-auth/v1", parties=count)), cluster,
                      Target("127.0.0.1", 2525, "mail.example.test", "smtp_starttls", RECORD_PROFILE),
                      MailProfile(), make_port_map(cluster, 35000))
