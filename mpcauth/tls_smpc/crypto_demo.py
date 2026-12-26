"""TEST ONLY: real MPC over fixed public vectors, with test-harness reconstruction.

No arbitrary key/message arguments are accepted. Never use this deployer to
collect real participant shares; applications use NativeCryptoBackend directly.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .config import load_node, local_cluster
from .contracts import LocalShare, PublicBytes
from .crypto import CryptoRequest, HMAC_SHA256, TLS12_PRF_SHA256
from .crypto_backend import NativeCryptoBackend
from .errors import SessionAbortedError
from .native_backend import default_binary, write_new_json
from .native_demo import prepare
from .native_transport import make_port_map
from .tests.crypto_vectors import (HMAC_VECTORS, PRF_KEY, PRF_SEED, PRF_LABEL, PRF_EXPECTED,
                                   split_test_value, xor_test_shares)


def run(root, count, algorithm, base_port, timeout, binary=None):
    cluster=local_cluster(count)
    transport=make_port_map(cluster,base_port)
    backends=[NativeCryptoBackend(binary or default_binary(count)) for _ in cluster.participants]
    if any(backend.describe()["party_count"]!=count for backend in backends):
        raise ValueError("binary participant count mismatch")
    session=prepare(root,cluster,transport,timeout=timeout)
    if algorithm=="hmac":
        key,data,expected=HMAC_VECTORS[0]
        expected=bytes.fromhex(expected);label=b"";operation=HMAC_SHA256
    else:
        key,data,expected,label=PRF_KEY,PRF_SEED,PRF_EXPECTED,PRF_LABEL
        operation=TLS12_PRF_SHA256
    shares=split_test_value(key,count)
    locals_=[load_node(root/node.id/"node.json",cluster) for node in cluster.participants]
    requests=[CryptoRequest(session.session_id,node.id,0,operation,LocalShare("key",shares[i]),
                            PublicBytes(data),label,len(expected)) for i,node in enumerate(cluster.participants)]
    write_new_json(root/"operation.json",requests[0].public_descriptor())
    for node,share in zip(cluster.participants,shares):
        write_new_json(root/node.id/"crypto-input.json",dict(key_share=share.hex(),data_share=""))
    started=time.monotonic()
    pool=ThreadPoolExecutor(max_workers=count)
    try:
        jobs={pool.submit(backends[i].compute,session,locals_[i],transport,requests[i]):i for i in range(count)}
        results=[None]*count
        for future in as_completed(jobs):results[jobs[future]]=future.result()
    finally:
        for backend in backends:backend.cancel()
        pool.shutdown(wait=True)
    for node,result in zip(cluster.participants,results):
        write_new_json(root/node.id/"derived.json",dict(operation_id=result.operation_id,
            participant_id=result.participant_id,share_hex=result.share.hex()))
    # This is the only collecting party: an explicitly test-only harness with public inputs.
    if xor_test_shares([result.share for result in results])!=expected:
        raise ValueError("public test vector mismatch")
    return dict(status="completed",test_only=True,test_vector_verified=True,algorithm=operation,
                party_count=count,output_bytes=len(expected),output="local-xor-shares",
                tls_session_available=False,elapsed_ms=(time.monotonic()-started)*1000)


def main(argv=None):
    parser=argparse.ArgumentParser(description="TEST ONLY HMAC/PRF MPC demo with public test vectors")
    parser.add_argument("--parties",type=int,default=3)
    parser.add_argument("--algorithm",choices=("hmac","prf"),default="hmac")
    parser.add_argument("--base-port",type=int,default=38000)
    parser.add_argument("--timeout",type=float,default=180)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--binary",type=Path)
    args=parser.parse_args(argv)
    temporary=None
    try:
        if args.output_dir is None:
            temporary=tempfile.TemporaryDirectory(prefix="tls-crypto-demo-")
            root=Path(temporary.name)/"run"
        else:root=args.output_dir.resolve()
        print(json.dumps(run(root,args.parties,args.algorithm,args.base_port,args.timeout,args.binary),indent=2))
        return 0
    except KeyboardInterrupt:return 130
    except (OSError, ValueError, SessionAbortedError, subprocess.SubprocessError) as error:
        print("crypto test demo failed ({})".format(type(error).__name__),file=sys.stderr)
        return 2
    finally:
        if temporary is not None:temporary.cleanup()


if __name__=="__main__":
    raise SystemExit(main())
