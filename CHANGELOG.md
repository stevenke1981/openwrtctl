# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.2.0] - 2026-12-14

### Added

- `transport = "local"` and `setup --local`: openwrtctl runs on the router itself with the router's
  own shell. A change that could cut access is confirmed only by a person who has opened a new
  connection; `--no-input` refuses such changes. `reboot`, `upgrade install` and `backup restore`
  say that openwrtctl ends with the router instead of waiting for it.
- System-wide configuration `/etc/openwrtctl/config.toml`, read when there is no other file.
- OpenWrt packages: `.ipk` (OpenWrt 24.10, opkg) and `.apk` (OpenWrt 25.12, apk-tools v3) for
  x86, ARM, AArch64 and MIPS routers, built by `packaging/openwrt/` and attached to releases.

### Changed

- The TLS cryptography is chosen by the features `aws-lc` (default) and `ring` (router packages);
  `keyring` is an optional default feature.

### Not tried

- Nothing has been run on a real router yet, neither from a computer nor installed on the router.

## [0.1.0] - 2026-12-13

### Added

- `openwrtctl mcp`: a Model Context Protocol server on stdio (protocol versions 2025-06-18 and
  2025-11-25) with read-only tools generated from the command line definition: `status`,
  `health`, `clients`, `traffic`, `ports`, `logs`, `uci_show`, `net_show`, `wifi_show`,
  `firewall_show`, `dhcp_show`, `system_show`, `pkg_list`, `pkg_info`, `service_list`,
  `upgrade_check`, `audit`, `alert`, `doctor` and `whoami`. Every call runs on a connection that
  refuses writes, is limited in time and size, and passes through a filter that hides the value
  of anything named like a secret.
- Documentation: README (English and Traditional Chinese), `docs/mcp.md`; CI for Windows, Linux
  and macOS.

### Not tried

- Nothing has been run against a real router yet.
