#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ ${1:-} == --help || ${1:-} == -h || $EUID == 0 ]]; then
    exec python3 -m biometric_auth.netem_demo "$@"
fi
exec sudo python3 -m biometric_auth.netem_demo "$@"
