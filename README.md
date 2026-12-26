# Vload for NETGEAR M5 and M6

The 0.3.42 source targets sing-box 1.14.11-vload. ARMv7 component tests passed under emulation. Existing firmware links below remain for the previous release. No new flashable image is included.

Yamux now delivers queued TCP bytes before reporting a peer reset. The relay can close its write side independently. Adaptive CPU pacing is restored for bulk TCP transfers. The firmware uses the Go core.

## MR5100-1Z1MES (M5)

[Download the M5 CWE and checksums](https://github.com/alaaabd90/vload-netgear/releases/tag/v0.3.41-mr5100.1) ? [Compatibility and setup](mr5100/README.md)

**Full passthrough is the M5 default on fresh installs.** Use the downstream MikroTik for VPN processing. Standalone M5 VPN connectivity remains unresolved on the tested SIM. Match the exact SKU and firmware baseline before flashing.

## MR6110-1S4MES (M6) downloads

- [0.3.41 firmware](https://github.com/alaaabd90/vload-netgear/releases/tag/v0.3.41) is for **MR6110-1S4MES only. Never use on MR5100.** The owner reported successful hardware tests in router VPN mode and passthrough to a MikroTik router. The generic package passed offline checks. Vendor signature, recovery and settings retention remain unverified. These tests do not establish flash safety on another device.
- [0.3.36 firmware](https://github.com/alaaabd90/vload-netgear/releases/tag/v0.3.36) is the previous generic SPK with adaptive Yamux selection. The generic image generates a per-device HTTPS certificate on first boot, so the browser certificate changes on first migration. Physical boot, vendor acceptance and on-device performance remain separate hardware checks.
- [0.3.34-dev.3 application components](https://github.com/alaaabd90/vload-netgear/releases/tag/v0.3.34-dev.3) are an older development archive, tested in ARM emulation only. **Do not flash the archive.**
- [0.3.35 firmware](https://github.com/alaaabd90/vload-netgear/releases/tag/v0.3.35) is an older generic release.

The MR6110 SPK and component packages are incompatible with the MR5100.

This version ranks equally loaded Yamux sessions using idle latency, first payload timing and sustained download progress. It keeps the existing per-profile connection budget, padding and routing preferences. A slow radio or destination can still limit throughput.

The router uses sing-box 1.14.10-vload. The About screen shows the application and engine versions. The dashboard keeps file imports and activation support. Phone-only controls and Quick Tiles have been removed.

## Netgear MR6110-1S4MES

The two modes are Netgear VPN and Full passthrough. Full passthrough pauses the local VPN for every downstream client while the SIM gateway and NAT remain available. Legacy per-device bypass selections are interpreted as Netgear VPN. Auto Connect preferences are preserved.

## Build on Linux

Use Go 1.26.2. The commands below build router application components. The stock filesystem, separate ARMv7 runtime, and plugins are required for device packaging. They are intentionally excluded. Do not upload a standalone binary as firmware.

```sh
mkdir -p bin
export CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7
for app in vload-netgear vload-netgear-engine device-probe; do
  go build -trimpath -ldflags="-s -w" -o bin/$app ./cmd/$app
done
```

## Checks

From a clean Linux shell with Node.js, generate the synthetic import fixtures locally and run the Go checks.

```sh
mkdir -p validation
node scripts/import_security_test.js
go test ./...
go vet ./...
```

Keep router state, customer profiles, account credentials and generated images out of Git. The repository includes application defaults, schema definitions, public verification material and synthetic unit tests only.

## Release publishing

For every MR6110 firmware release, attach the reviewed generic MR6110-1S4MES .secc.spk to its matching GitHub release and verify the downloaded SHA-256. Repository visibility follows the owner's current instruction; the publisher records it and never changes it. Build from the clean stock tree with --device-tls. Exclude all saved profiles, examples, runtime state, credentials and management keys. Never publish personalized builds. Verify the extracted tree, headers, boot units, ARM startup, HTTPS and UI before recording reviewed_generic_sha256 in integration-audit.json. Use scripts/publish-spk.py with the reviewed build directory and numeric version. Do not mark the release complete until download verification succeeds.

Use Python 3.11+, requests and Git Credential Manager. After review run `python scripts/publish-spk.py BUILD_DIRECTORY 0.3.41`. The generic SPK generates a self-signed HTTPS certificate per router in persistent storage. The browser certificate changes on first migration. Manual acceptance on hardware requires separate verification.

## ARMv7 runtime validation

After reconstructing the pinned core, run the following from the repository root on Linux with Go 1.26.2. Supply appropriate CGO_CFLAGS and CGO_LDFLAGS for the ARM hard-float sysroot. The runtime directory must also contain compatible libcronet.so and executable vload-mieru and vload-trojan-go binaries. The validator requires qemu-arm and a compatible target sysroot including libgcc_s.so.1.

```sh
sh scripts/build-arm-components.sh "$RUNTIME_DIR"
sh scripts/verify-arm-runtime.sh "$RUNTIME_DIR" "$ARM_SYSROOT"
```

The validator uses the host engine to translate Vload preferences before testing the ARM core. A bare core rejects the application metadata. These tests cover configuration and helper availability only. Verify real connections and hardware separately.

## Multiplexed connections

The client still selects the least busy available tunnel and counts pending stream reservations. After a reservation it rotates the selected tunnel to the back of the pool to share equal-load ties. Profile concurrency and padding are preserved. A Yamux limit of 24 sets a maximum per profile, with up to four connections in the web and DNS pool and twenty in the other pool when Brutal is disabled. Connections open on demand. This change does not modify outbound route weights or failover policy.

Run the profile and transport tests on Linux after preparing the pinned dependencies. The transport tests require the matching patched Yamux source in the adjacent directory.

```sh
go test -race ./...
(cd .work/sing-box && go test -race github.com/sagernet/sing-mux)
```
