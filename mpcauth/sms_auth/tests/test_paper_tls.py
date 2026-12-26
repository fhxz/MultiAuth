from collections import deque
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

from sms_auth.paper_tls import PaperConnection
from tls_smpc.contracts import ReadRequest


class PaperAdapterTests(TestCase):
    def test_missing_or_wrong_sized_preparation_never_falls_back(self):
        request_session=SimpleNamespace(session_id='a'*64)
        paper=SimpleNamespace(request=request_session,records=deque(),read=Mock())
        adapter=PaperConnection(paper)
        with self.assertRaisesRegex(ValueError,'no prepared'):
            adapter.read(ReadRequest('a'*64,0,47))
        paper.read.assert_not_called()
        paper.records.append(('receive',47,'material'))
        with self.assertRaisesRegex(ValueError,'read bound'):
            adapter.read(ReadRequest('a'*64,1,46))
        paper.read.assert_not_called()
