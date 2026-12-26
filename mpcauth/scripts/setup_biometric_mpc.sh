#!/usr/bin/env bash
# Pinned official release; installs only under biometric_auth/runtime.
set -euo pipefail
project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    echo 'This installer supports Linux x86_64. Build MP-SPDZ v0.4.3 separately and pass --spdz-home.' >&2
    exit 2
fi
mpc_runtime="$project_dir/biometric_auth/runtime"
mpc_archive="$mpc_runtime/mp-spdz-0.4.3.tar.xz"
mpc_install="$mpc_runtime/mp-spdz-0.4.3"
mkdir -p "$mpc_runtime"
if [[ -e "$mpc_install" ]]; then
    echo "Refusing to overwrite existing installation: $mpc_install"
    echo 'Use: python3 -m biometric_auth.mpc build'
    exit 0
fi
if [[ ! -e "$mpc_archive" ]]; then
    curl -fL --retry 2 --connect-timeout 20 --max-time 600 \
        -o "$mpc_archive" \
        https://github.com/data61/MP-SPDZ/releases/download/v0.4.3/mp-spdz-0.4.3.tar.xz
fi
echo "4b5f4f7a79f31365288fe4498ba2b70afc314c028696929c8d259ef50ab2e759  $mpc_archive" | sha256sum --check --status
tar -xf "$mpc_archive" -C "$mpc_runtime"
python3 -m biometric_auth.mpc build
