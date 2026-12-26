"""One mutually authenticated TLS connection for every pair of participants."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ..config import digest
from ..metrics import CURRENT
from .protocol import Channel, CoordinationError, MAX_FRAME, PROTOCOL, recv_exact


class Sockets:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = set()
        self.closed = False

    def add(self, connection):
        with self.lock:
            if self.closed:
                connection.close()
                raise CoordinationError("transport closed")
            self.items.add(connection)
        return connection

    def discard(self, connection):
        with self.lock:
            self.items.discard(connection)

    def close(self):
        with self.lock:
            self.closed = True
            sockets = list(self.items)
            self.items.clear()
        for connection in sockets:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()


def certificate_identity(der, cluster):
    try:
        cert = x509.load_der_x509_certificate(der)
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise CoordinationError("control peer cannot use a CA certificate")
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if len(names) != 1 or not isinstance(names[0], x509.DNSName):
            raise CoordinationError("control certificate requires exactly one DNS identity")
        matches = [p.id for p in cluster.participants if p.tls_server_name == names[0].value]
        if len(matches) != 1:
            raise CoordinationError("control certificate is not a cluster participant")
        return matches[0]
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension) as exc:
        raise CoordinationError("invalid control peer certificate") from exc


class ControlMesh:
    def __init__(self, session, local, deadline):
        self.session, self.local, self.deadline = session, local, deadline
        self.recorder = CURRENT.get()  # workers do not inherit ContextVar state
        self.sockets = Sockets()
        self.peers = {}
        self._exchange_pool = None
        self._lock = threading.Lock()
        # Explicit CA only. SSLContext() also avoids ambient SSLKEYLOGFILE logging.
        self.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.client.hostname_checks_common_name = False
        for context in (self.client, self.server):
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cafile=str(local.peer_ca_file))
            context.load_cert_chain(str(local.cert_file), str(local.key_file))
        own = x509.load_pem_x509_certificate(local.cert_file.read_bytes())
        if certificate_identity(own.public_bytes(serialization.Encoding.DER), session.cluster) != local.participant_id:
            raise CoordinationError("local control certificate identity mismatch")

    def close(self):
        self.sockets.close()
        if self._exchange_pool is not None:
            self._exchange_pool.shutdown(wait=False, cancel_futures=True)
            self._exchange_pool = None

    def _register(self, connection, peer_id):
        with self._lock:
            if peer_id in self.peers or peer_id == self.local.participant_id:
                raise CoordinationError("duplicate or self control peer")
            self.peers[peer_id] = (connection, Channel(self.session, self.local.participant_id, peer_id))

    def _connect(self, peer):
        while True:
            connection = self.sockets.add(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            try:
                connection.settimeout(min(0.5, self.deadline.remaining()))
                connection.connect((peer.host, peer.control_port))
                break
            except (ConnectionRefusedError, TimeoutError):
                self.sockets.discard(connection)
                connection.close()
                self.deadline.remaining()
                self.deadline.cancelled.wait(0.03)
        connection.settimeout(self.deadline.remaining())
        secured = self.client.wrap_socket(connection, server_hostname=peer.tls_server_name, do_handshake_on_connect=False)
        self.sockets.add(secured)
        self.sockets.discard(connection)
        secured.do_handshake()
        if certificate_identity(secured.getpeercert(binary_form=True), self.session.cluster) != peer.id:
            raise CoordinationError("unexpected control server identity")
        self._register(secured, peer.id)

    def _accept(self, listener, count, index):
        for _ in range(count):
            listener.settimeout(self.deadline.remaining())
            connection, _address = listener.accept()
            self.sockets.add(connection)
            connection.settimeout(self.deadline.remaining())
            secured = self.server.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
            self.sockets.add(secured)
            self.sockets.discard(connection)
            secured.do_handshake()
            peer_id = certificate_identity(secured.getpeercert(binary_form=True), self.session.cluster)
            if self.session.cluster.participant(peer_id).index >= index:
                raise CoordinationError("unexpected incoming control connection")
            self._register(secured, peer_id)

    def open(self):
        me = self.session.cluster.participant(self.local.participant_id)
        listener = self.sockets.add(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.local.listen_host, me.control_port))
            listener.listen(self.session.cluster.party_count)
            with ThreadPoolExecutor(max_workers=self.session.cluster.party_count) as pool:
                futures = [pool.submit(self._accept, listener, me.index-1, me.index)]
                futures += [pool.submit(self._connect, p) for p in self.session.cluster.participants if p.index > me.index]
                try:
                    for future in as_completed(futures):
                        future.result()
                except BaseException:
                    self.close()
                    raise
            self.sockets.discard(listener)
            listener.close()
            if len(self.peers) != self.session.cluster.party_count-1:
                raise CoordinationError("incomplete control mesh")
            self.exchange("hello", {"protocol": PROTOCOL})
            return self
        except BaseException:
            self.close()
            raise

    def send(self, peer_id, kind, body):
        connection, channel = self.peers[peer_id]
        encoded = channel.encode(kind, body)
        connection.settimeout(self.deadline.remaining())
        connection.sendall(encoded)
        if self.recorder is not None:
            self.recorder.add("control.sent_bytes", len(encoded))

    def receive(self, peer_id, kinds):
        connection, channel = self.peers[peer_id]
        size = int.from_bytes(recv_exact(connection, 4, self.deadline), "big")
        if not 1 <= size <= MAX_FRAME:
            raise CoordinationError("control frame length exceeds limit")
        data = recv_exact(connection, size, self.deadline)
        if self.recorder is not None:
            self.recorder.add("control.received_bytes", size+4)
        return channel.decode(data, kinds)

    def broadcast(self, kind, body):
        for peer_id in self.peers:
            self.send(peer_id, kind, body)

    def exchange(self, kind, body):
        # Each TLS socket is owned by only one worker during this round.
        def pair(peer):
            self.send(peer, kind, body)
            return peer, self.receive(peer, {kind})[1]
        result = {self.local.participant_id: body}
        if self._exchange_pool is None:
            self._exchange_pool = ThreadPoolExecutor(max_workers=len(self.peers))
        futures = [self._exchange_pool.submit(pair, peer) for peer in self.peers]
        try:
            for future in as_completed(futures):
                peer, received = future.result()
                result[peer] = received
        except BaseException:
            self.close()
            raise
        return result

    def agree(self, stage, value):
        body = dict(stage=stage, digest=digest(value))
        for kind in ("agree", "ready"):
            messages = self.exchange(kind, body)
            if any(message != body for message in messages.values()):
                raise CoordinationError("participants disagree at " + stage)
        return body["digest"]
