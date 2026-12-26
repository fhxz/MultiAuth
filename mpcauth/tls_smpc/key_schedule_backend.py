"""Compose two real N-party PRF operations without reconstructing any secret."""

from .crypto_backend import NativeCryptoBackend
from .errors import ContractError
from .key_schedule import KeyScheduleRequest, KeyScheduleResult
from .native_transport import EMPPortMap


class KeyScheduleBackend:
    def __init__(self, crypto):
        if not isinstance(crypto, NativeCryptoBackend):
            raise ContractError("key schedule requires the native MPC crypto backend")
        self.crypto = crypto

    def cancel(self):
        self.crypto.cancel()

    def plan(self, request):
        if not isinstance(request, KeyScheduleRequest):
            raise ContractError("expected KeyScheduleRequest")
        # Only lengths/slots affect the circuit; this dummy is never evaluated.
        expansion = request.expansion_request(bytes(48))
        return dict(master=self.crypto.plan(request.master_request()), expansion=self.crypto.plan(expansion))

    def derive(self, session, local, transport, request, checkpoint=None):
        """Coordinator supplies a public phase barrier; standalone callers arrange peers.

        Native sequence slots 0 and 1 are reserved for this fresh session. The
        native backend consumes both slots, including failed attempts.
        """
        if not isinstance(request, KeyScheduleRequest):
            raise ContractError("expected KeyScheduleRequest")
        local.validate_for(session.cluster)
        request.validate_for(session, local.participant_id)
        if not isinstance(transport, EMPPortMap) or transport.cluster != session.cluster:
            raise ContractError("key schedule EMP transport belongs to another cluster")
        master_op = request.master_request()
        master = self.crypto.compute(session, local, transport, master_op).validate_for(master_op)
        if checkpoint is not None:
            checkpoint("key-schedule-master", dict(operation_id=master_op.operation_id,
                                                   schedule_id=request.operation_id))
        expansion_op = request.expansion_request(master.share)
        block = self.crypto.compute(session, local, transport, expansion_op).validate_for(expansion_op)
        return KeyScheduleResult.from_shares(request, master.share, block.share)
