"""One-use real EMP preprocessing with late, collectively checked public inputs.

Only dimensions, key identity and session/sequence are fixed offline. The real
nonce, ciphertext, AAD and tag are provided online; the Boolean circuit checks
that every participant supplied the same public bytes. No AES key is opened.
"""

from dataclasses import replace

from . import aead_state
from .aead import AeadRequest, AeadResult, AES128_BLOCK, GCM_ENCRYPT
from .aead_backend import NativeAeadBackend, parse_result
from .native_backend import node_lock
from .preprocessing import PreparedCrypto


class PreparedAead(PreparedCrypto):
    request_type = AeadRequest
    backend_type = NativeAeadBackend
    command = "--aead-prepare"
    directory = "native-prepared-aead"

    @staticmethod
    def template(operation):
        return operation.preparation_template()

    def inputs(self, operation):
        operation = replace(operation, online_public=True)
        with node_lock(self.local) as root:
            key = aead_state.load_key(root, self.session.cluster, self.local.participant_id,
                                     operation.key_id, "aes-block" if operation.mode == AES128_BLOCK else "gcm")
            if operation.mode == GCM_ENCRYPT:
                # Reserve before any input is released, including a failed run.
                aead_state.reserve_nonce(root, operation.key_id, operation.nonce, operation.operation_id)
        return dict(job_id=self.job_id, key_share=key.hex(),
                    data_share=operation.data.hex() if operation.secret else "",
                    operation=operation.public_descriptor())

    def parse(self, stdout, operation):
        online = replace(operation, online_public=True)
        value = parse_result(stdout, getattr(self, "result_code", self.process.returncode), self.plan, online, self.job_id)
        if operation.mode == GCM_ENCRYPT:
            result = AeadResult(operation.operation_id, operation.participant_id, operation.mode,
                               ciphertext=bytes.fromhex(value["ciphertext_hex"]), tag=bytes.fromhex(value["tag_hex"]))
        else:
            result = AeadResult(operation.operation_id, operation.participant_id, operation.mode,
                               share=bytes.fromhex(value["share_hex"]))
        return result.validate_for(operation)
