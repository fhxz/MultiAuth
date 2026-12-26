"""Relay-owned raw gateway TCP connection. No ordinary client TLS context."""

import ipaddress
import queue
import select
import socket
import threading

from ..handshake.codec import MAX_RECORD, TLS12
from .protocol import CoordinationError, recv_exact
from .transport import Sockets
from ..metrics import CURRENT


class GatewayRelay:
    def __init__(self, target, deadline):
        if target.connection_mode != "direct_tls":
            raise CoordinationError("coordination v1 supports direct TLS only; SMTP STARTTLS is pending")
        self.target, self.deadline = target, deadline
        self.sockets = Sockets()
        self._connection = None
        self.recorder = CURRENT.get()

    @property
    def is_open(self):
        return self._connection is not None and self._connection.fileno() >= 0

    def _addresses(self):
        try:
            ipaddress.IPv4Address(self.target.host)
            return [(self.target.host, self.target.port)]
        except ValueError:
            result = queue.Queue(maxsize=1)
            def resolve():
                try:
                    result.put(socket.getaddrinfo(self.target.host, self.target.port, socket.AF_INET, socket.SOCK_STREAM))
                except OSError as exc:
                    result.put(exc)
            # A stalled system resolver must not extend the protocol deadline.
            threading.Thread(target=resolve, daemon=True).start()
            while True:
                try:
                    addresses = result.get(timeout=min(0.05, self.deadline.remaining()))
                    break
                except queue.Empty:
                    continue
            if isinstance(addresses, Exception):
                raise CoordinationError("gateway DNS resolution failed") from addresses
            return [item[4] for item in addresses]

    def connect(self):
        for address in self._addresses():
            connection = self.sockets.add(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            try:
                connection.settimeout(self.deadline.remaining())
                connection.connect(address)
                self._connection = connection
                return self
            except OSError:
                self.sockets.discard(connection)
                connection.close()
                self.deadline.remaining()
        raise CoordinationError("cannot connect to configured gateway")

    def send(self, records):
        if not self.is_open:
            raise CoordinationError("gateway connection is closed")
        self._connection.settimeout(self.deadline.remaining())
        self._connection.sendall(records)
        if self.recorder is not None:
            self.recorder.add("gateway.tls_sent_bytes", len(records))

    def read_record(self, maximum=MAX_RECORD):
        if not self.is_open:
            raise CoordinationError("gateway connection is closed")
        header = recv_exact(self._connection, 5, self.deadline)
        size = int.from_bytes(header[3:5], "big")
        if header[1:3] != TLS12 or not 1 <= size <= maximum:
            raise CoordinationError("invalid gateway plaintext record header")
        value = header + recv_exact(self._connection, size, self.deadline)
        if self.recorder is not None:
            self.recorder.add("gateway.tls_received_bytes", len(value))
        return value

    def assert_waiting_for_client(self):
        if not self.is_open:
            raise CoordinationError("gateway connection closed before handoff")
        readable, _, _ = select.select([self._connection], [], [], 0)
        if readable:
            # The full TLS 1.2 server flight is consumed. Before ClientKeyExchange,
            # any further data/EOF means an alert, close or unsupported early data.
            raise CoordinationError("gateway closed or sent unexpected data while waiting for ECDHE")

    def close(self):
        self.sockets.close()
