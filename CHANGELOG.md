# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
