#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${project_dir}/build"
bin_dir="${build_dir}/bin"
port="${MPCAUTH_PORT:-19000}"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT

if [[ ! -x "${bin_dir}/auth_passcode_3PC" ]]; then
    echo "Build first: cmake -S . -B build && cmake --build build -j" >&2
    exit 1
fi

mkdir -p "${tmp_dir}/certs"
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${tmp_dir}/certs/client.key" \
    -out "${tmp_dir}/certs/client.pem" \
    -subj /CN=localhost -days 1 >/dev/null 2>&1

bits="$(printf '0%.0s' {1..256})"
"${bin_dir}/create_authshare_3PC" gen_deltas > "${tmp_dir}/delta.bin"
"${bin_dir}/create_authshare_3PC" gen_authshares "${tmp_dir}/delta.bin" "${bits}" > "${tmp_dir}/pass.bin"
"${bin_dir}/create_authshare_3PC" gen_authshares "${tmp_dir}/delta.bin" "${bits}" > "${tmp_dir}/gt.bin"

for party in 1 2 3; do
    skip=$((party - 1))
    dd if="${tmp_dir}/pass.bin" of="${tmp_dir}/pass-${party}.bin" \
        bs=33032 count=1 skip="${skip}" status=none
    dd if="${tmp_dir}/gt.bin" of="${tmp_dir}/gt-${party}.bin" \
        bs=33032 count=1 skip="${skip}" status=none
    pass_share="$(base64 "${tmp_dir}/pass-${party}.bin" | tr -d '\n')"
    gt_share="$(base64 "${tmp_dir}/gt-${party}.bin" | tr -d '\n')"
    delta="$(base64 "${tmp_dir}/delta.bin" | tr -d '\n')"
    printf '{"partyInt":%d,"passcodeShare":"%s","passcodeGroundTruth":"%s","delta":"%s","ipAddrs":["","127.0.0.1","127.0.0.1","127.0.0.1"],"port":%s,"certPath":"%s/certs","circuitFileLocation":"%s/files","useRouter":false}\n' \
        "$skip" "$pass_share" "$gt_share" "$delta" "$port" "$tmp_dir" "$build_dir" \
        > "${tmp_dir}/payload-${party}.json"
done

for party in 1 2 3; do
    "${bin_dir}/auth_passcode_3PC" "$(< "${tmp_dir}/payload-${party}.json")" \
        > "${tmp_dir}/party-${party}.log" 2>&1 &
done
wait

for party in 1 2 3; do
    echo "===== party ${party} ====="
    sed -n '1,4p' "${tmp_dir}/party-${party}.log"
done
