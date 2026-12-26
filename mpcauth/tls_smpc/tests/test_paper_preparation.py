"""Lifecycle and commitment regressions; full interop is exercised by the benchmark."""
from collections import deque
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from tls_smpc.paper.session import PaperSession
from tls_smpc.paper.ec import multiply
from tls_smpc.config import digest
from tls_smpc.coordination.protocol import CoordinationError


def encrypted_record(byte):
    return b'\x17\x03\x03\x00\x11'+bytes([byte])*17


class PaperPreparationTests(TestCase):
    def test_record_material_prepared_before_connection_without_keys(self):
        session=PaperSession.__new__(PaperSession)
        session.state='HANDSHAKE_PREPARED';session.records=deque();session.lanes=2
        session.keys=None;session.mesh=Mock();session._prepare=Mock(return_value='material')
        session.prepare_exchange([('send',47),('receive',8)])
        self.assertEqual(session.state,'HANDSHAKE_PREPARED')
        self.assertEqual(len(session.records),2)
        self.assertIsNone(session.keys)
        with self.assertRaises(ValueError):session.prepare_exchange([('send',1)])
        # Online consumption is still forbidden before the TLS handshake.
        with self.assertRaises(ValueError):session._next('send',47)

    def test_changed_ephemeral_point_rejected_before_material_generation(self):
        session=PaperSession.__new__(PaperSession)
        session.state='INITIALIZED';session.mesh=Mock();session.sum=Mock()
        session.request=SimpleNamespace(session_id='a'*64,cluster=SimpleNamespace(
            participants=[SimpleNamespace(id='node-1')]))
        salt=bytes(32)
        commitment=digest(dict(point=multiply(1).hex(),salt=salt.hex(),session='a'*64))
        session.mesh.exchange.return_value={'node-1':dict(value=commitment)}
        session._exchange_public=Mock(return_value=[multiply(2)+salt])
        with patch('tls_smpc.paper.session.fresh_scalar',return_value=1):
            with self.assertRaisesRegex(ValueError,'commitment mismatch'):session.prepare_handshake()
        session.sum.prepare.assert_not_called()

    def online_session(self, flight):
        session=PaperSession.__new__(PaperSession)
        session.state='CONNECTED';session.wire_seq=0;session.is_relay=False
        session.encrypted_server_records=2
        session.request=SimpleNamespace(session_id='a'*64, target=SimpleNamespace(server_name='peer.test'),
            cluster=SimpleNamespace(relay_id='node-1'))
        session.random=bytes(32);session.public=multiply(1);session.scalar=1;session.index=1
        session.hs=object();session.verifier=Mock()
        session.mesh=Mock();session.sum=Mock();session.sum.consume.return_value=bytes(32)
        session._consume=Mock(return_value=bytes(152))
        session._open=Mock(side_effect=RuntimeError('opening checkpoint'))
        server_hello=b'\x16\x03\x03\x00\x01\x02'
        session.mesh.receive.side_effect=[('tls-record',dict(number=1,data=server_hello.hex())),*flight]
        return session

    def test_hello_precedes_key_derivation_and_batch_agreement_precedes_opening(self):
        ccs=b'\x14\x03\x03\x00\x01\x01'
        records=[ccs,encrypted_record(1),encrypted_record(2)]
        session=self.online_session([('tls-record',dict(number=i,data=r.hex())) for i,r in enumerate(records,2)])
        events=Mock()
        events.attach_mock(session.mesh,'mesh')
        events.attach_mock(session.sum,'sum')
        events.attach_mock(session._consume,'derive')
        events.attach_mock(session._open,'open')
        with patch('tls_smpc.paper.session.wire.server_hello',return_value=multiply(2)):
            with self.assertRaisesRegex(RuntimeError,'opening checkpoint'):
                session.handshake_online()
        self.assertEqual([c[0] for c in events.mock_calls],['mesh.agree','mesh.receive','mesh.agree',
            'sum.consume','derive','mesh.receive','mesh.receive','mesh.receive','mesh.agree','open'])
        stage,batch=session.mesh.agree.call_args.args
        self.assertEqual(stage,'server-flight')
        self.assertEqual(batch,dict(hello_binding=session.sum.consume.call_args.args[1],number=2,
            direction='receive',records=[r.hex() for r in records]))

    def test_incomplete_reordered_or_inconsistent_flight_never_opens_handshake_keys(self):
        first=dict(number=2,data=encrypted_record(1).hex())
        second=dict(number=3,data=encrypted_record(2).hex())
        for case in ('truncated','reordered','inconsistent'):
            with self.subTest(case=case):
                flight={'truncated':[('tls-record',first),EOFError('truncated')],
                    'reordered':[('tls-record',second),('tls-record',first)],
                    'inconsistent':[('tls-record',first),('tls-record',second)]}[case]
                session=self.online_session(flight)
                if case=='inconsistent':
                    session.mesh.agree.side_effect=[None,None,CoordinationError('participants disagree')]
                with patch('tls_smpc.paper.session.wire.server_hello',return_value=multiply(2)):
                    with self.assertRaises((EOFError,ValueError,CoordinationError)):
                        session.handshake_online()
                session._open.assert_not_called()
                session._consume.assert_called_once()
                self.assertEqual(session.state,'HANDSHAKING')
