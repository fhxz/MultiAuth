"""TEST ONLY orchestration of fixed public AES/GCM vectors.

This harness deliberately collects synthetic output shares for comparison.
It has no option accepting real keys or arbitrary plaintext.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

from .aead import AeadRequest, AES128_BLOCK, GCM_ENCRYPT, GCM_DECRYPT
from .aead_backend import NativeAeadBackend
from .config import local_cluster, load_node
from .errors import SessionAbortedError
from .native_backend import default_binary, write_new_json
from .native_demo import prepare
from .native_transport import make_port_map
from .tests.aead_vectors import AES_KEY, AES_PLAIN, AES_EXPECTED, GCM_VECTORS
from .tests.crypto_vectors import split_test_value, xor_test_shares


def run(root, count=3, mode="gcm", base_port=41000, timeout=180, binary=None):
    cluster = local_cluster(count)
    transport = make_port_map(cluster, base_port)
    NativeAeadBackend(binary or default_binary(count))  # Fail before provisioning when not built.
    session = prepare(root, cluster, transport, timeout=timeout)
    locals_ = [load_node(root/node.id/"node.json", cluster) for node in cluster.participants]
    key_id = secrets.token_hex(32)
    if mode == "aes":
        key, plain, expected = AES_KEY, AES_PLAIN, AES_EXPECTED
        nonce, aad, tag = b"", b"", b""
    else:
        key, nonce, plain, aad, expected, tag = GCM_VECTORS[2]
    for local, node, share in zip(locals_, cluster.participants, split_test_value(key, count)):
        NativeAeadBackend(binary or default_binary(count)).import_key(cluster, local, key_id, share,
                                                                    "aes-block" if mode == "aes" else "gcm")
        write_new_json(root/node.id/"aead-key.json", dict(key_share=share.hex()))

    def phase(name, op_mode, data, secret, sequence, auth_tag=b""):
        values = split_test_value(data, count) if secret else [data]*count
        requests = [AeadRequest(session.session_id, node.id, sequence, key_id, op_mode, values[i], secret,
                                nonce, aad, auth_tag) for i, node in enumerate(cluster.participants)]
        write_new_json(root/(name+".json"), requests[0].public_descriptor())
        for node, value in zip(cluster.participants, values):
            write_new_json(root/node.id/(name+"-input.json"), dict(data_share=value.hex() if secret else ""))
        backends = [NativeAeadBackend(binary or default_binary(count)) for _ in locals_]
        pool = ThreadPoolExecutor(max_workers=count)
        try:
            jobs = {pool.submit(backends[i].compute, session, locals_[i], transport, requests[i]): i for i in range(count)}
            results = [None]*count
            for future in as_completed(jobs): results[jobs[future]] = future.result()
        finally:
            for backend in backends: backend.cancel()
            pool.shutdown(wait=True)
        for node, result in zip(cluster.participants, results):
            value = dict(operation_id=result.operation_id, participant_id=result.participant_id)
            if result.mode == GCM_ENCRYPT:
                value.update(ciphertext_hex=result.ciphertext.hex(), tag_hex=result.tag.hex())
            else:
                value.update(share_hex=result.share.hex())
            write_new_json(root/node.id/(name+"-output.json"), value)
        return results

    started = time.monotonic()
    if mode == "aes":
        results = phase("aes", AES128_BLOCK, plain, True, 0)
        if xor_test_shares([r.share for r in results]) != expected:
            raise ValueError("AES public test vector mismatch")
    else:
        encrypted = phase("encrypt", GCM_ENCRYPT, plain, True, 0)
        if any(r.ciphertext != expected or r.tag != tag for r in encrypted):
            raise ValueError("GCM public encryption vector mismatch")
        decrypted = phase("decrypt", GCM_DECRYPT, expected, False, 1, tag)
        if xor_test_shares([r.share for r in decrypted]) != plain:
            raise ValueError("GCM public decryption vector mismatch")
    return dict(status="completed", test_only=True, test_vector_verified=True, mode=mode,
                party_count=count, tls_session_available=False, elapsed_ms=(time.monotonic()-started)*1000)


def main(argv=None):
    parser = argparse.ArgumentParser(description="TEST ONLY public AES/GCM vectors via real MPC")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--mode", choices=("aes", "gcm"), default="gcm")
    parser.add_argument("--base-port", type=int, default=41000)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args(argv)
    temporary = None
    try:
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="tls-aead-demo-")
            root = Path(temporary.name)/"run"
        else:
            root = args.output_dir.resolve()
        print(json.dumps(run(root, args.parties, args.mode, args.base_port, args.timeout, args.binary), indent=2))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, SessionAbortedError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print("AEAD test demo failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    finally:
        if temporary is not None: temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
