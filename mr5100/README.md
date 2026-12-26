Current manager source targets 0.3.42-mr5100.1 and sing-box 1.14.11-vload. The published image below remains at 0.3.41-mr5100.1.

# NETGEAR M5 MR5100-1Z1MES | 0.3.41-mr5100.1

**Only for MR5100-1Z1MES with NTGX55_12.04.18.00 and PRI 23114767 04.05.** Never use this CWE on an MR6110, MR5200, or another SKU. This is a custom firmware image. Verify the model, firmware baseline and SHA-256 before use. Back up your settings and have a recovery plan. Maintain uninterrupted power during installation and provisioning.

## Using a downstream VPN router

Full passthrough is the default for a fresh installation. The M5 supplies the cellular connection and NAT. Run Vload on the downstream MikroTik. Clients connected directly to the M5 will use cellular data without the MikroTik VPN. The separate stock NETGEAR IP Passthrough setting stays unchanged.

An explicit mode saved before upgrade takes precedence. An older installation with Auto Connect enabled and no saved mode retains its VPN behavior. Check **VPN processing** in the M5 Vload dashboard and select **Full passthrough** when the MikroTik handles the VPN. The local Connect button is disabled in this mode. The dashboard uses HTTPS on port 8787 at the M5 LAN address.

## Included changes

- ARMv7 build of sing-box 1.14.10-vload with Yamux reset handling, independent TCP half-close, and adaptive bulk TCP pacing.
- Lite status display and a four-second power button handler for orderly shutdown.
- LAN address detection, per-device HTTPS certificates and locked profile support.

## Verification

The exact CWE booted on one MR5100-1Z1MES. The upgrade retained the previous mode, activation, saved profile list and preferences. After selecting Full passthrough, a second physical boot retained it. The downstream MikroTik completed three certificate-verified HTTPS requests and a 128 KiB download both before and after the restart. Two clean-data ARM emulation boots verified the default mode and certificate persistence. A physical factory reset was not performed. The four-second shutdown handler was checked offline only.

## Scope and known limitations

This release targets Full passthrough. In standalone Netgear VPN mode, profile 1 previously experienced outbound TCP and TLS failures on the tested SIM. A fresh downstream VPN connection also failed when both VPN engines were active. Keep only the downstream VPN active in this setup. No standalone VPN fix is claimed. Carrier acceptance, recovery and settings retention on other devices are unverified.

## Firmware

`vload-netgear-MR5100-1Z1MES-0.3.41-mr5100.1-lite.secc.cwe`

SHA-256 `60c816cceceb2448b968b297faa6ceac1744f4fe510276db07b7db33a9072aad`

## Source layout

Apply `git apply mr5100/manager.patch` to a separate clean checkout of this tag before building the M5 manager. It changes only the M5 mode initialization, UI labels and tests. The default source tree continues to target the MR6110. The sibling C sources and service units cover the Lite LCD, modem status query helper and power key. The firmware contains the device-side status collector. Generate the font header with `make_font.py` from the directory containing the C sources on a Linux host with the Terminus console font. The hardware-specific stock image and packaging inputs are separate. GitHub source archives are not flashable.
