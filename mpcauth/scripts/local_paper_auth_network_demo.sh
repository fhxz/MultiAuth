#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "Usage: bash scripts/local_paper_auth_network_demo.sh [--servers N] (N >= 2, default: 3)"
}

server_count=3
if (( $# )); then
    if [[ $# == 1 && $1 == --help ]]; then
        usage
        exit 0
    fi
    if [[ $# != 2 || $1 != --servers || ! ${2:-} =~ ^[1-9][0-9]*$ || $2 == 1 ]]; then
        usage >&2
        exit 2
    fi
    server_count=$2
fi

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
demo_dir="$(mktemp -d)"
trap 'if [[ -f "${demo_dir}/server-state/supervisor.json" ]]; then python3 -m paper_auth.worker --config "${demo_dir}/cluster.json" stop-local --state-root "${demo_dir}/server-state" >/dev/null 2>&1 || true; fi; rm -rf "${demo_dir}"' EXIT

cd "$project_dir"
quiet_setup() {
    if ! "$@" >>"$demo_dir/setup.log" 2>&1; then
        cat "$demo_dir/setup.log" >&2
        exit 1
    fi
}
quiet_setup python3 -m paper_auth.worker --config "$demo_dir/cluster.json" init --servers "$server_count" --base-port 25100
quiet_setup cmake -S . -B build -DPAPER_AUTH_PARTIES="$server_count"
quiet_setup cmake --build build --target "paper_auth_mpc_${server_count}" -j2
quiet_setup scripts/generate_paper_auth_test_certs.sh "$demo_dir/certs" "$server_count"
quiet_setup python3 -m paper_auth.worker --config "$demo_dir/cluster.json" start-local --cert-dir "$demo_dir/certs" --state-root "$demo_dir/server-state"

quiet_setup python3 -m paper_auth.worker --config "$demo_dir/cluster.json" wait-local --state-root "$demo_dir/server-state" --cert-dir "$demo_dir/certs"

python3 -m paper_auth.client create-random-credential --output "$demo_dir/alice.credential.json"
python3 -m paper_auth.client enroll --config "$demo_dir/cluster.json" --ca-file "$demo_dir/certs/ca.pem" --credential-file "$demo_dir/alice.credential.json" --username alice --credential-id credential_1
python3 -m paper_auth.client authenticate --config "$demo_dir/cluster.json" --ca-file "$demo_dir/certs/ca.pem" --credential-file "$demo_dir/alice.credential.json" --username alice --credential-id credential_1
