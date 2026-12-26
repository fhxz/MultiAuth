#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <empty-cert-directory> <server-count>" >&2
    exit 2
fi

cert_dir="$1"
server_count="$2"

if ! [[ "$server_count" =~ ^[0-9]+$ ]] || (( server_count < 2 )); then
    echo "server-count must be an integer of at least 2" >&2
    exit 2
fi
if [[ -e "$cert_dir" ]] && [[ -n "$(find "$cert_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "certificate directory must be absent or empty: $cert_dir" >&2
    exit 2
fi

mkdir -p "$cert_dir"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
    -keyout "$cert_dir/ca.key" -out "$cert_dir/ca.pem" \
    -subj '/CN=paper-auth-local-test-ca' >/dev/null 2>&1

for index in $(seq 1 "$server_count"); do
    server_id="$(printf 'server-%03d' "$index")"
    openssl req -newkey rsa:2048 -nodes -sha256 \
        -keyout "$cert_dir/$server_id.key" -out "$cert_dir/$server_id.csr" \
        -subj "/CN=$server_id.example.test" -addext "subjectAltName=DNS:$server_id.example.test" \
        >/dev/null 2>&1
    openssl x509 -req -sha256 -days 2 \
        -in "$cert_dir/$server_id.csr" \
        -CA "$cert_dir/ca.pem" -CAkey "$cert_dir/ca.key" -CAcreateserial \
        -out "$cert_dir/$server_id.pem" -copy_extensions copy >/dev/null 2>&1
    rm "$cert_dir/$server_id.csr"
done

echo "Generated TEST CA and $server_count distinct node certificates in $cert_dir (valid 2 days)"
