# vload-netgear 0.3.33

Private router source release using sing-box 1.14.9-vload. The About screen shows the application and engine versions. The dashboard keeps file imports and activation support. Phone-only controls and Quick Tiles have been removed.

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

For every Netgear firmware release, attach the reviewed generic MR6110-1S4MES .secc.spk to its matching private GitHub release and verify the downloaded SHA-256. Build from the clean stock tree with --device-tls. Exclude all saved profiles, examples, runtime state, credentials and management keys. Never publish personalized builds. Verify the extracted tree, headers, boot units, ARM startup, HTTPS and UI before recording reviewed_generic_sha256 in integration-audit.json. Use scripts/publish-spk.py with the reviewed build directory and numeric version. Do not mark the release complete until download verification succeeds.

Use Python 3.11+, requests and Git Credential Manager. After review run `python scripts/publish-spk.py BUILD_DIRECTORY 0.3.33`. The generic SPK generates a self-signed HTTPS certificate per router in persistent storage. The browser certificate changes on first migration. Manual acceptance on hardware requires separate verification.
