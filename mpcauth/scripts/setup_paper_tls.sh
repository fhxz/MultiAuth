#!/usr/bin/env bash
# Isolated, pinned MP-SPDZ build for genuine file-backed MASCOT preprocessing.
# Ubuntu prerequisites: clang cmake make git curl libgmp-dev libsodium-dev
# libssl-dev libboost-dev libboost-filesystem-dev libboost-iostreams-dev
# libboost-thread-dev python3-gmpy2. No sudo or system installation here.
set -euo pipefail
project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
paper_home="${1:-$project_dir/tls_smpc/runtime/spdz-paper}"
archive="$project_dir/tls_smpc/runtime/mp-spdz-0.4.3.tar.xz"
mkdir -p "$(dirname "$paper_home")"
if [[ ! -d "$paper_home" ]]; then
    if [[ ! -f "$archive" ]]; then
        curl -fL --retry 2 -o "$archive" \
            https://github.com/data61/MP-SPDZ/releases/download/v0.4.3/mp-spdz-0.4.3.tar.xz
    fi
    echo "4b5f4f7a79f31365288fe4498ba2b70afc314c028696929c8d259ef50ab2e759  $archive" | sha256sum --check --status
    mkdir "$paper_home"
    tar -xf "$archive" -C "$paper_home" --strip-components=1
fi
paper_home="$(cd "$paper_home" && pwd)"
pin_dependency() {
    local directory="$1" url="$2" revision="$3"
    if [[ ! -d "$directory/.git" && ! -f "$directory/.git" ]]; then
        git clone "$url" "$directory"
        git -C "$directory" checkout --detach "$revision"
    fi
    [[ "$(git -C "$directory" rev-parse HEAD)" == "$revision" ]] || {
        echo "Unexpected dependency revision: $directory" >&2; exit 1;
    }
    git -C "$directory" submodule update --init --recursive
}
pin_dependency "$paper_home/deps/SimplestOT_C" https://github.com/mkskeller/SimplestOT_C.git \
    7ef7666909e493a18c99efe56f97cc4d13723005
pin_dependency "$paper_home/deps/libOTe" https://github.com/mkskeller/softspoken-implementation.git \
    558f74d5b6bd557b62bfb06699f014c0931da466
if [[ ! -f "$paper_home/CONFIG.mine" ]]; then
    cat > "$paper_home/CONFIG.mine" <<'EOF'
USE_KOS = 0
AVX_OT = 0
GDEBUG =
MY_CFLAGS = -Wno-error=deprecated-declarations
EOF
fi
# Preserve a locally configured dependency prefix. Fail rather than quietly
# accepting an unsafe build configuration. Never use Fake-Offline or INSECURE.
if rg -n 'INSECURE|FAKE_|USE_KOS[[:space:]]*=[[:space:]]*1' "$paper_home/CONFIG.mine"; then
    echo 'Unsafe benchmark configuration is not supported.' >&2; exit 1
fi
env -u DEBUG make -C "$paper_home" mascot-offline.x mascot-party.x AVX_OT=0 -j2
python3 - "$paper_home" <<'PY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1])
result={name:hashlib.sha256((p/name).read_bytes()).hexdigest()
        for name in ('mascot-offline.x','mascot-party.x','libSPDZ.so','CONFIG.mine')}
(p/'paper-build.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
PY
