"""Retain a fully handshaken collective TLS connection for one later operation.

Preparation contacts the real gateway. This is connection pre-establishment,
not input-independent MPC preprocessing or a resumable TLS ticket.
"""

import threading
import time

from .api import open_session
from .errors import ContractError


class PreparedTLSSession:
    def __init__(self, request, local, backend, lease_seconds=300):
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 600:
            raise ContractError("invalid prepared TLS lease")
        self.request, self.local, self.backend = request, local, backend
        self.lease_seconds = lease_seconds
        self.lock = threading.RLock()
        self.connection = self.timer = None
        self.state = "NEW"
        self.expires = None

    def prepare(self):
        with self.lock:
            if self.state != "NEW":
                raise ContractError("prepared TLS handle is single-use")
            self.state = "PREPARING"
        connection = None
        try:
            connection = open_session(self.request, self.local, self.backend)
            with self.lock:
                if self.state != "PREPARING":
                    raise ContractError("TLS preparation cancelled")
                self.connection = connection
                self.expires = time.monotonic()+self.lease_seconds
                self.state = "READY"
                self.timer = threading.Timer(self.lease_seconds, self.cancel)
                self.timer.daemon = True
                self.timer.start()
            return self
        except BaseException:
            if connection is not None:
                connection.abort("tls_preparation_failed")
            self.cancel()
            raise

    def require_ready(self, request):
        with self.lock:
            if (self.state != "READY" or request != self.request or self.expires is None
                    or time.monotonic() >= self.expires or self.connection.state != "OPEN"):
                raise ContractError("no matching live prepared TLS connection")

    def take(self, request):
        with self.lock:
            # A failed consumption attempt invalidates the local connection too.
            try:
                self.require_ready(request)
            except BaseException:
                self.cancel()
                raise
            self.state = "CONSUMED"
            self.timer.cancel()
            connection, self.connection = self.connection, None
            return connection

    def cancel(self):
        with self.lock:
            if self.state in ("CONSUMED", "ABORTED"):
                return
            self.state = "ABORTED"
            if self.timer is not None:
                self.timer.cancel()
            connection, self.connection = self.connection, None
        if connection is not None:
            connection.abort("prepared_tls_cancelled_or_expired")
        else:
            self.backend.cancel()
