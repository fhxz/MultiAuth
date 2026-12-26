#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'HELP'
用法：bash scripts/local_paper_auth_netem_test.sh [--servers N] [--repeats R] [--server-rtt-ms MS] [--client-rtt-ms MS]
       [--server-rate-mbit MBIT] [--client-rate-mbit MBIT] [--check-bandwidth]
默认运行一组：三方注册和认证 3 次，两类链路附加 RTT 均为 20 ms。
每对链路每方向带宽默认值：服务器间 2000 Mbit/s，客户端与服务器间 100 Mbit/s。
--check-bandwidth  在认证前用 iperf3 检查双向吞吐
HELP
}
servers=3
repeats=3
network_args=()
while (( $# )); do
    case "$1" in
        --servers|--repeats)
            if [[ ! ${2:-} =~ ^[1-9][0-9]*$ ]]; then usage >&2; exit 2; fi
            if [[ $1 == --servers ]]; then
                servers=$2
                if [[ ${#servers} -gt 3 ]] || (( servers < 2 || servers > 253 )); then
                    echo '节点数应为 2 到 253。' >&2; exit 2
                fi
            else
                repeats=$2
            fi
            shift 2 ;;
        --server-rtt-ms|--client-rtt-ms|--server-rate-mbit|--client-rate-mbit)
            if [[ $# -lt 2 || $2 == --* ]]; then usage >&2; exit 2; fi
            network_args+=("$1" "$2")
            shift 2 ;;
        --check-bandwidth) network_args+=(--check-bandwidth); shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

cd "$(dirname "${BASH_SOURCE[0]}")/.."
cmake -S . -B build -DPAPER_AUTH_PARTIES="$servers"
cmake --build build --target "paper_auth_mpc_$servers" -j2

privileges=()
if (( EUID != 0 )); then privileges=(sudo); fi
"${privileges[@]}" python3 -m paper_auth.netem_demo --servers "$servers" --repeats "$repeats" "${network_args[@]}"
echo '本组实验已完成。'
