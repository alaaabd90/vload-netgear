#!/bin/sh
# Build only the MR6110 application executables using a compatible ARM hard-float toolchain.
set -eu
cd "$(dirname "$0")/.."
: "${CGO_CFLAGS:?Set the target libc include flags}"
: "${CGO_LDFLAGS:?Set the target libc and linker flags}"
out="${1:-$PWD/bin/linux-arm}"
mkdir -p "$out"
out=$(cd "$out" && pwd)
test -f .work/sing-box/go.mod || { echo "Run scripts/prepare_core.py first" >&2; exit 1; }
export GOOS=linux GOARCH=arm GOARM=7
export CC="${CC:-arm-linux-gnueabihf-gcc}" CXX="${CXX:-arm-linux-gnueabihf-g++}"
for app in vload-netgear vload-netgear-engine device-probe; do
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/$app" "./cmd/$app"
done
cd .work/sing-box
tags=with_conntrack,with_clash_api,with_quic,with_wireguard,with_utls,with_openvpn,with_openconnect,with_gvisor,with_naive_outbound,with_purego,netgo,osusergo,tfogo_checklinkname0
CGO_ENABLED=1 go build -buildvcs=false -mod=readonly -trimpath -tags="$tags" \
    -ldflags="-s -w -checklinkname=0 -linkmode external -extldflags -static-libgcc" \
    -o "$out/vload-netgear-core" ./cmd/sing-box

# Reject the 0.3.34 regression where only the dashboard recognized pacing.
for component in vload-netgear vload-netgear-core; do
    LC_ALL=C grep -aFq '/run/vload-pacing-on' "$out/$component" || { echo "Missing TCP pacing marker in $component" >&2; exit 1; }
done
LC_ALL=C grep -aFq '/proc/stat' "$out/vload-netgear-core" || { echo "Missing CPU sampler" >&2; exit 1; }
