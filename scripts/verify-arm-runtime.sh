#!/bin/sh
# Local configuration tests only. Runs the production translator on the host and the ARM core in QEMU.
set -eu
runtime=$(cd "$1" && pwd)
sysroot=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."
for f in vload-netgear-core libcronet.so vload-mieru vload-trojan-go; do
    test -s "$runtime/$f" || { echo "Missing $f" >&2; exit 1; }
done
test -f "$sysroot/lib/ld-linux-armhf.so.3"
test -f "$sysroot/lib/libgcc_s.so.1"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export VLOAD_ARM_RUNTIME="$runtime" VLOAD_ARM_SYSROOT="$sysroot"
for plugin in vload-mieru vload-trojan-go; do
    ln -s "$runtime/$plugin" "$tmp/$plugin"
    test -x "$tmp/$plugin"
done
cat > "$tmp/vload-netgear-core" <<'WRAPPER'
#!/bin/sh
exec qemu-arm -cpu cortex-a7 -L "$VLOAD_ARM_SYSROOT" -E "LD_LIBRARY_PATH=$VLOAD_ARM_RUNTIME" "$VLOAD_ARM_RUNTIME/vload-netgear-core" "$@" 2>>"$VLOAD_CHECK_LOG"
WRAPPER
export VLOAD_CHECK_LOG="$tmp/diagnostic"
chmod 700 "$tmp/vload-netgear-core"
touch "$VLOAD_CHECK_LOG"
"$tmp/vload-netgear-core" version > "$tmp/version"
grep -Fx 'sing-box version 1.14.11-vload' "$tmp/version"
for tag in with_gvisor with_naive_outbound with_wireguard; do
    grep -q "$tag" "$tmp/version"
done
CGO_ENABLED=0 go build -buildvcs=false -mod=readonly -o "$tmp/engine" ./cmd/vload-netgear-engine
export VLOAD_TEST_ENGINE="$tmp/engine"
if ! go test -v -count=1 ./cmd/vload-netgear -run '^Test(EffectiveSettingsCore|AndroidFileLockModesAndRedaction|AndroidPluginMappings|AndroidSniffingModes|IdentityPersistenceAndCorruption|ActivationBindingAndWindow|LockedProfileCompatibilityAndTampering)$'; then
    cat "$VLOAD_CHECK_LOG" >&2
    exit 1
fi
