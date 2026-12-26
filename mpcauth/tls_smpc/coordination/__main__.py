"""Independent participant CLI. Python callers retain PreparedHandshake in process."""

import argparse
import json
from pathlib import Path
import signal
import sys
import time

from ..config import load_cluster, load_json, load_node
from ..errors import SessionAbortedError
from ..crypto_backend import NativeCryptoBackend
from ..key_exchange_backend import MASCOTKeyExchangeBackend, MASCOTTransport
from ..key_schedule_backend import KeyScheduleBackend
from ..native_backend import default_binary, load_session, write_new_json
from ..native_transport import EMPPortMap
from .coordinator import Coordinator


def main(argv=None):
    parser = argparse.ArgumentParser(description="One node: collectively verify gateway and prepare ECDHE (no Finished)")
    for name in ("cluster", "session", "node", "transport", "credentials", "spdz-home", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--emp-transport", type=Path,
                        help="also send ClientKeyExchange and derive keys using this EMP port map")
    parser.add_argument("--crypto-binary", type=Path)
    parser.add_argument("--hold-seconds", type=float, default=0,
                        help="diagnostic retention before closing; continuation uses the Python handle")
    args = parser.parse_args(argv)
    coordinator = None
    previous = signal.getsignal(signal.SIGTERM)
    def terminate(*_):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, terminate)
    try:
        if not 0 <= args.hold_seconds <= 3600 or args.output.exists():
            raise ValueError("invalid retention time or output already exists")
        cluster = load_cluster(args.cluster)
        session = load_session(args.session, cluster)
        local = load_node(args.node, cluster)
        transport = MASCOTTransport.from_dict(load_json(args.transport), cluster)
        schedule = emp = None
        if args.emp_transport is not None:
            emp = EMPPortMap.from_dict(load_json(args.emp_transport), cluster)
            schedule = KeyScheduleBackend(NativeCryptoBackend(args.crypto_binary or default_binary(cluster.party_count)))
        elif args.crypto_binary is not None:
            raise ValueError("--crypto-binary requires --emp-transport")
        coordinator = Coordinator(MASCOTKeyExchangeBackend(args.spdz_home, args.cache_dir))
        with coordinator.prepare(session, local, transport, args.credentials) as prepared:
            private = dict(premaster_share=prepared.key_exchange.premaster_share.hex())
            if schedule is not None:
                keys = coordinator.derive_keys(prepared, schedule, emp)
                private["key_shares"] = {name: getattr(keys, name).data.hex() for name in
                    ("master_secret", "client_write_key", "server_write_key", "client_write_iv", "server_write_iv")}
            write_new_json(args.output, dict(prepared.public_summary(), **private))
            print(json.dumps(prepared.public_summary()), flush=True)
            if args.hold_seconds:
                time.sleep(args.hold_seconds)
        return 0
    except (ValueError, OSError, SessionAbortedError) as exc:
        print("coordination error: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if coordinator is not None:
            coordinator.cancel()
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
