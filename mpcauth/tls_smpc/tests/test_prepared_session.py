import unittest
from unittest.mock import Mock, patch

from tls_smpc.prepared_session import PreparedTLSSession
from tls_smpc.errors import ContractError


class PreparedSessionTests(unittest.TestCase):
    def prepared(self):
        backend = Mock()
        connection = Mock(state="OPEN")
        handle = PreparedTLSSession("bound-request", "local", backend)
        with patch("tls_smpc.prepared_session.open_session", return_value=connection) as opening:
            handle.prepare()
            opening.assert_called_once_with("bound-request", "local", backend)
        self.addCleanup(handle.cancel)
        return handle, connection, backend

    def test_transfer_once_does_not_close_live_session(self):
        handle, connection, backend = self.prepared()
        self.assertIs(handle.take("bound-request"), connection)
        handle.cancel()
        with self.assertRaises(ContractError): handle.take("bound-request")
        connection.abort.assert_not_called()
        backend.cancel.assert_not_called()

    def test_mismatch_burns_connection_without_reopening(self):
        handle, connection, _ = self.prepared()
        with self.assertRaises(ContractError): handle.take("other-request")
        connection.abort.assert_called_once()
        self.assertEqual(handle.state, "ABORTED")
        with self.assertRaises(ContractError): handle.take("bound-request")
        with self.assertRaises(ContractError): handle.prepare()

    def test_expired_and_cancelled_connections_cannot_be_consumed(self):
        for expired in (True, False):
            handle, connection, _ = self.prepared()
            if expired:
                handle.expires = 0
            else:
                handle.cancel()
            with self.assertRaises(ContractError): handle.take("bound-request")
            connection.abort.assert_called_once()

    def test_preparation_failure_cancels_backend(self):
        backend = Mock()
        handle = PreparedTLSSession("bound-request", "local", backend)
        with patch("tls_smpc.prepared_session.open_session", side_effect=ValueError("failed")):
            with self.assertRaises(ValueError): handle.prepare()
        backend.cancel.assert_called_once()
        self.assertEqual(handle.state, "ABORTED")
