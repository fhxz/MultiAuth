"""Read-only configuration inspection; never starts an Email experiment."""

import argparse
import json
from pathlib import Path
import sys

from .api import capabilities
from .config import Deployment, NodeBundle, local_deployment


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("describe", help="report implemented capabilities")
    example = commands.add_parser("example", help="print a public N-party example to stdout")
    example.add_argument("--parties", type=int, default=3)
    for name in ("inspect", "inspect-node"):
        command = commands.add_parser(name, help="validate configuration structure, not runtime readiness")
        command.add_argument("--config", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "describe":
            result = capabilities()
        elif args.command == "example":
            result = local_deployment(args.parties).to_dict()
        else:
            node = NodeBundle(args.config) if args.command == "inspect-node" else None
            deployment = node.deployment if node is not None else Deployment.load(args.config)
            result = dict(status="configuration_valid", deployment_digest=deployment.binding,
                          party_count=deployment.cluster.party_count, target=deployment.target.to_dict(),
                          mail_layout=deployment.mail.layout(), capabilities=capabilities(),
                          credentials_checked=False, network_checked=False)
            if node is not None:
                result["participant_id"] = node.local.participant_id
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError) as exc:
        print("Email configuration rejected: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
