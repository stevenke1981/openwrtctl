# openwrtctl

`openwrtctl` inspects, configures and secures an OpenWrt router from the command line, over SSH
or the ubus HTTP API. It also runs as a Model Context Protocol (MCP) server, so that an AI
assistant can look at the router with read-only tools.

openwrtctl is an independent project. It is not affiliated with, endorsed by or supported by the
OpenWrt project. OpenWrt is a trademark of its owner.

## Not tried on a real router

Every part of openwrtctl was written and tested against a fake router (canned ubus answers, a
fake `ssh` program, servers on 127.0.0.1) and against the documentation and sources of OpenWrt's
own components. **Nothing has been run on a real device yet.** Field names, objects and package
differences between releases may be wrong in places. Read what a command would change before you
confirm it, use `--dry-run`, keep a backup, and do not start with a router you cannot reach
physically. Please report what does not match your router.

## What it does

- Shows the state of the router: status, health, devices on the network, traffic, listening
  ports and who can reach them, and the system log.
- Changes settings (UCI, interfaces, Wi-Fi, firewall, DHCP, system) with a rollback: the router
  restores the old settings by itself unless a new connection confirms the new ones.
- Lists, installs and removes packages, controls services, saves and restores the configuration,
  checks for a new release and installs one with many checks first.
- Audits the settings for risks, and fixes the ones that have a clear right answer.
- Runs a check once for a scheduler and can push changes to a webhook.
- Offers the read-only commands as tools to an AI assistant (`openwrtctl mcp`).

## What it cannot do

- It does not manage more than one router at a time; run it once per router with `--config`.
- It cannot make a router secure by itself. The audit lists what it can see; custom nftables
  includes, ipsets and packages it does not know are reported as "cannot tell", not as fine.
- Over the HTTP transport it can do only what the router's rpcd access rules allow, and no
  `exec` (usually refused) and no stdin. SSH can do everything.
- It does not support OpenWrt releases older than 24.10 beyond what happens to work.
- It does not replace LuCI for tasks it has no command for; `uci` and `ubus` reach most things.

## Install

Ready-made programs for Windows, Linux and macOS are on the
[releases page](https://github.com/stevenke1981/openwrtctl/releases/latest): unpack the archive and
put `openwrtctl` on your `PATH`.

To build it yourself instead:

You need a recent stable Rust toolchain (Rust 1.95 or newer).

```
git clone https://github.com/stevenke1981/openwrtctl.git
cd openwrtctl
cargo install --path .
```

Supported routers: OpenWrt 24.10 (`opkg`) and 25.12 (`apk`).

### On the router itself

openwrtctl can also run on the router, with the router's own shell instead of SSH
(`transport = "local"`). The releases page has packages for the common router CPUs: `.ipk` for
OpenWrt 24.10 and `.apk` for 25.12. Find your architecture with
`. /etc/openwrt_release; echo $DISTRIB_ARCH`, copy the matching file to `/tmp` on the router, then:

```
opkg install /tmp/openwrtctl_VERSION-r1_ARCH.ipk                    # 24.10
apk add --allow-untrusted /tmp/openwrtctl-VERSION-r1_ARCH.apk       # 25.12 (packages are not signed)
openwrtctl doctor
openwrtctl status
```

The package installs `/etc/openwrtctl/config.toml` with `transport = "local"`. A change that could
cut your access is confirmed only by you, after you have opened a new connection, because a
connection from the router to itself proves nothing; see [docs/safety.md](docs/safety.md). The
packages were installed, upgraded and removed in OpenWrt root file system containers (x86_64 and
aarch64) by CI only; nothing has run on a real router. Architectures, building and limits:
[packaging/openwrt/README.md](packaging/openwrt/README.md).

## First connection over SSH with a key

openwrtctl runs your system's `ssh` program, so your keys, agent, aliases and known hosts just
work, and openwrtctl never sees a password. Put a public key on the router once (LuCI, System,
Administration, SSH-Keys, or `ssh-copy-id root@192.0.2.1`) and check that `ssh root@192.0.2.1`
works without a password prompt. Then:

```
openwrtctl setup 192.0.2.1   # test the connection, then write the configuration
openwrtctl trust             # show the host key and, after you confirm, trust it
openwrtctl doctor            # configuration, ssh program, address, identity, sign-in, permissions
openwrtctl status
```

`setup` tests the connection before it writes anything and asks for what is missing (exit status
3 with `--no-input`). The configuration file and the options are described in
[docs/configuration.md](docs/configuration.md). Use `--http` for the ubus HTTP API instead; the
password then comes from a command, the credential store, `OPENWRTCTL_PASSWORD` or a prompt, and
is never written to the configuration file.

`openwrtctl <command> --help` lists the options of a command. `--json` prints machine-readable
output. `--yes` answers confirmations, `--no-input` never asks (exit status 3 instead). A command
that changes something takes `--dry-run`, which shows the change and sends no write.

## Examples

```
# Look
openwrtctl status
openwrtctl health
openwrtctl clients --online
openwrtctl traffic
openwrtctl ports                      # who can reach each listening service: router, LAN or internet
openwrtctl logs --program dropbear --level warn --lines 50

# Settings
openwrtctl uci show wireless          # keys are masked
openwrtctl net show
openwrtctl wifi show
openwrtctl firewall show
openwrtctl dhcp show
openwrtctl system show
openwrtctl system set --timezone Europe/Berlin --ntp 0.pool.ntp.org
openwrtctl dhcp host add printer aa:bb:cc:dd:ee:ff 192.0.2.50 --dry-run
openwrtctl firewall forward add --name web --proto tcp --port 8080 --to 192.0.2.50:80

# Packages, services, backup, firmware
openwrtctl pkg list
openwrtctl pkg info dropbear
openwrtctl service list
openwrtctl backup create -o router.tar.gz   # contains passwords and keys: keep it private
openwrtctl upgrade check
openwrtctl reboot

# Security
openwrtctl audit
openwrtctl audit fix --dry-run
openwrtctl alert --no-update
```

The options above are the ones planned in the design; `--help` of your build is the truth.

## Commands

| Command | What it does |
|---|---|
| `setup` | Write the configuration and test the connection |
| `doctor` | Check configuration, address, identity, sign-in and permissions |
| `whoami` | Show how openwrtctl is connected |
| `trust` | Show or reset the trusted SSH host key or TLS certificate |
| `config` | Create or show the configuration |
| `ubus` | List ubus objects or call any of them (writes need `--write` and a confirmation) |
| `exec` | Run a program on the router (always asks first) |
| `status` | Model, OpenWrt version, uptime and internet connection |
| `health` | Memory, flash, load, temperature, links and errors in the log |
| `clients` | Devices on the network: leases, Wi-Fi signal and names |
| `traffic` | Bytes and current rate per interface |
| `ports` | Listening services and who can reach them |
| `logs` | System log, filtered by program, level or text |
| `uci` | Read or change any setting |
| `net` | Show or change interfaces, addresses and routes |
| `wifi` | Show or change radios and wireless networks, create a guest network |
| `firewall` | Zones, rules and port forwards |
| `dhcp` | Address pool, fixed leases and local DNS names |
| `system` | Host name, time zone and time servers |
| `pkg` | List, search, install or remove packages |
| `service` | List, start, stop, enable or disable services |
| `backup` | Save or restore the configuration |
| `upgrade` | Check for, download and install a new OpenWrt release |
| `reboot` | Restart the router and wait until it is back |
| `audit` | Find risky settings and fix them |
| `alert` | Check health and security; push changes to a webhook |
| `mcp` | Model Context Protocol server on stdio |

More: [docs/safety.md](docs/safety.md) (how changes are applied and undone),
[docs/audit.md](docs/audit.md), [docs/alerts.md](docs/alerts.md) (checks on a schedule),
[docs/upgrade.md](docs/upgrade.md), [docs/mcp.md](docs/mcp.md).

## How the rollback protects you

A wrong network, firewall or Wi-Fi change can cut the connection you use to fix it. So settings
change only in one way:

1. openwrtctl shows what will change (old and new value) and asks. `--dry-run` stops here and
   sends no write at all.
2. The new settings are applied as a whole, or not at all. Settings that somebody else staged
   but did not commit are never touched; the command refuses instead.
3. A watchdog on the router restores the old settings after a timeout (90 seconds unless the
   change set says otherwise), no matter what happens to your computer or your connection.
4. Only a brand-new connection, opened after the change is active, confirms it. If that
   connection does not work, nothing confirms, and the router goes back by itself. The command
   then ends with exit status 8 ("change undone").
5. After the confirmation every option is read back and compared. "The call returned 0" is not
   treated as success.

A change that would lock you out cannot be confirmed over the old address; the command then
refuses with an explanation, or confirms through the new address. Limits (for example what
survives a power cut during the wait) are in [docs/safety.md](docs/safety.md). This mechanism is
new and untested on hardware: until you have seen it work on a router you can reach physically,
do not rely on it.

## AI assistants (MCP)

`openwrtctl mcp` is an MCP server on stdio. It offers the commands that only read as tools and
runs them on a connection that refuses every write. Wi-Fi keys, passwords and other secrets are
never part of a result. Setup for Claude Code, Claude Desktop, Codex and Cursor, the list of
tools and the safety notes are in [docs/mcp.md](docs/mcp.md). Text from the router (host names,
SSIDs, log lines) is data: keep tool approval on in your client.

## Safety rules

- Commands that change the router, or are hard to undo, show old and new and ask first. With
  `--no-input` that is exit status 3; `--yes` answers the question.
- Settings change only through the rollback described above.
- The MCP server and `alert` without `--push` never write to the router. The MCP connection
  refuses writes whatever a command does.
- Passwords, Wi-Fi keys, private keys and tokens are not printed, logged or put into error
  messages or process arguments (a process list is readable by others); they are read from
  stdin, a command or the credential store.
- Host names, SSIDs, device names and log lines come from strangers and are escaped before they
  are shown in a terminal.
- A setting is read back after it was changed.
- A part that cannot be read is shown as unreadable with the reason, never as good, and does not
  hide the rest of a report.
- Backups, restores and firmware upgrades wait until a settings change is confirmed or undone:
  they would otherwise save or flash settings that nobody confirmed.
- Removing packages or stopping services that connections depend on (Wi-Fi, DHCP, network
  drivers, the SSH or web server) needs `--force`; packages the router cannot start without are
  never removed.
- No telemetry. openwrtctl talks only to the router you configure, to `downloads.openwrt.org`
  for `upgrade` and the release checks (also the `upgrade_check`, `audit` and `alert` tools of
  the MCP server), to `sysupgrade.openwrt.org` only for `upgrade install --with-packages` (it gets
  the model, the release and the names of your added and removed packages), and, if you ask for
  it, to your webhook.

## Exit codes

| Status | Meaning |
|---|---|
| 0 | OK |
| 1 | Failed, or the result needs attention (a finding, a failed check) |
| 2 | Wrong usage |
| 3 | Input needed and nobody can be asked (`--no-input`, no terminal) |
| 4 | The router rejected the sign-in |
| 5 | Permission denied |
| 6 | Router unreachable |
| 7 | Identity changed (SSH host key or TLS certificate) |
| 8 | Change undone (rolled back) |

## Development

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests use a fake router and servers on 127.0.0.1; they never contact a real device or scan a
network. Commands never print: `commands::<group>::<command>::run` returns an `Outcome`, and
only `cli` prints. Everything goes through `ctx.router`, and every call says whether it reads or
writes. After the packages are merged, run the ignored tests of the MCP server too:

```
cargo test -- --ignored mcp
```

## License

MIT, see [LICENSE](LICENSE).
