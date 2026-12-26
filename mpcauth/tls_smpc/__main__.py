"""Offline configuration tools. These commands never start a TLS/MPC session."""

import argparse
import json
from pathlib import Path
import sys

from .config import load_cluster, load_node, local_cluster


def main(argv=None):
    parser = argparse.ArgumentParser(description="TLS-in-SMPC interface/configuration tools (no backend)")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-config", help="generate public N-party loopback configuration")
    generate.add_argument("--parties", type=int, required=True)
    generate.add_argument("--base-port", type=int, default=31000)
    generate.add_argument("--cluster-id", default="local-tls-smpc")
    generate.add_argument("--output", type=Path, help="NEW file; omit to print JSON")
    validate = commands.add_parser("validate-config", help="validate topology and optional node-local paths")
    validate.add_argument("--config", type=Path, required=True)
    validate.add_argument("--node-config", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "generate-config":
            cluster = local_cluster(args.parties, args.base_port, args.cluster_id)
            encoded = json.dumps(cluster.to_dict(), indent=2) + "\n"
            if args.output is None:
                sys.stdout.write(encoded)
            else:
                # Exclusive creation: never overwrite an existing configuration.
                with args.output.open("x", encoding="utf-8") as handle:
                    handle.write(encoded)
            return 0
        cluster = load_cluster(args.config)
        result = dict(status="configuration_valid", backend_status="not_implemented",
                      party_count=cluster.party_count, cluster_digest=cluster.cluster_digest,
                      relay_id=cluster.relay_id, participation="all")
        if args.node_config:
            node = load_node(args.node_config, cluster)
            result["participant_id"] = node.participant_id
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, OSError) as exc:
        print("configuration error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
