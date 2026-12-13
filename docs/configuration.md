# Configuration

Start with one of these. They test the connection first and save only what worked:

```console
$ openwrtctl setup 192.0.2.1                    # SSH with your own key (recommended)
$ openwrtctl setup 192.0.2.1 --http --keyring   # HTTP API with a password
$ openwrtctl setup --local                      # on the router itself, see below
```

`openwrtctl doctor` checks every step of the connection and says what to do about a problem.
`openwrtctl config path` prints which file is used, `config show` the settings in use, `config init`
writes a file with every key and its default value.

## Which file

1. `--config FILE`, else
2. `$OPENWRTCTL_CONFIG`, else
3. your own file (`config path` shows where; on Linux `~/.config/openwrtctl/config.toml`), else,
   only on Linux and other Unix systems,
4. the system-wide file `/etc/openwrtctl/config.toml`. The OpenWrt packages of openwrtctl install
   it with `transport = "local"`.

Only one file is read; nothing is merged. `setup` and `config init` always write your own file (or
the one given with `--config`), which then replaces the system-wide one for you. `setup` starts it
as a copy of the system-wide file, so that its other settings stay.

| Variable | Meaning |
|---|---|
| `OPENWRTCTL_CONFIG` | Configuration file (`--config` wins) |
| `OPENWRTCTL_STATE_DIR` | Folder for `certificates.json` and alert baselines |
| `OPENWRTCTL_SSH` | `ssh` program to use; `ssh-keygen` and `ssh-keyscan` are taken from the same folder |
| `OPENWRTCTL_PASSWORD` | Password for the HTTP API |

The file is TOML. Every key is optional; an unknown key is an error.

## `[router]`

| Key | Default | Meaning |
|---|---|---|
| `name` | `"openwrt"` | Label in alerts |
| `host` | `""` | Address or host name; with `ssh` also an alias from `~/.ssh/config`. Not used with `local` |
| `transport` | `"ssh"` | `"ssh"`, `"http"` or `"local"` |
| `connect_timeout_secs` | `5` | Limit for opening a connection |

## `[ssh]`

| Key | Default | Meaning |
|---|---|---|
| `user` | `""` | Empty: what your SSH configuration says, else `root` |
| `port` | `0` | 0: what your SSH configuration says, else 22 |
| `key_file` | `""` | Private key (`~/` works). Empty: your agent and default keys |

openwrtctl runs the `ssh` program of your system, so aliases, jump hosts, agents and hardware keys
work as usual. It never asks for a password: put your public key on the router (LuCI: System >
Administration > SSH-Keys, or `/etc/dropbear/authorized_keys`) and load a key that has a passphrase
into your agent.

- **The host key must be known**, whatever `StrictHostKeyChecking` says in your configuration.
  `openwrtctl trust` shows the fingerprint and adds the key to your known hosts after you confirm.
  Compare it with what the router itself shows, for example over a cable:
  `dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`. With `--yes` nobody compares it.
- **A changed host key** stops everything (exit status 7). Only `openwrtctl trust --reset` replaces
  it; `ssh-keygen` keeps a copy of the old file. Behind a jump host the key cannot be read this way:
  run `ssh HOST` once instead.
- When your SSH configuration sets the user to the name you have on this computer, that looks like
  "not set" and `root` is used. Set `ssh.user` in that case.
- On Linux and macOS, connections are shared for 60 seconds (`ControlMaster`). Windows' OpenSSH
  cannot do that, so every command signs in again there.
- Commands travel over the standard input of the remote shell and not as its argument, because
  dropbear refuses commands over 9000 bytes. The router needs `dd`, which is part of every standard
  image.

### Secrets on the router

Other programs on the router can read the arguments of every process. Therefore calls that write
values or whose parameters look like a secret do not use the `ubus` program: they go through `ucode`,
which reads them from its standard input. `ucode`, `ucode-mod-fs` and `ucode-mod-ubus` are
dependencies of `firewall4` and so part of the standard images since 22.03. Without them,
openwrtctl sends calls without a secret through `ubus` and refuses the others.

## `[http]`

Needs `uhttpd-mod-ubus` and `rpcd`, which come with LuCI.

| Key | Default | Meaning |
|---|---|---|
| `url` | `""` | Empty: `https://HOST/ubus` |
| `username` | `"root"` | A login from `/etc/config/rpcd` |
| `source` | `"auto"` | `auto`, `command`, `keyring`, `env` or `prompt` |
| `password_command` | `[]` | Program and arguments that print the password, e.g. `["pass", "show", "router"]` |
| `keyring_service` | `"openwrtctl"` | Service name in the credential store; the account is `USER@HOST:PORT` |
| `verify` | `false` | `true`: the certificate must be valid for the system's certificate authorities |

- **Password.** `auto` takes the first of: `password_command`, credential store,
  `OPENWRTCTL_PASSWORD`, a question in the terminal. The command runs without a shell, has 60
  seconds, and its first line counts. The password is never written to a file. A rejected password is
  tried once.
- **Certificate.** Routers use self-signed certificates. With `verify = false`, `setup` and
  `openwrtctl trust` show the SHA-256 of the certificate and remember it after you confirm, before
  any password is sent; only that one is accepted from then on. In a terminal, another command
  remembers a first certificate by itself and prints its SHA-256. Without a terminal, with
  `--no-input` and in `mcp` it never does: run `trust` first. `openwrtctl trust --reset` accepts a
  new one.
- `http://` addresses work with a warning: everybody on the way can read the password.
- Redirects and proxies are not used.

What SSH can do and HTTP cannot:

- **Change settings.** Changes are applied by a program on the router that gets the new settings on
  its standard input and undoes them unless they are confirmed; the HTTP API cannot give a program
  input. Over HTTP every command that would change something stops before it sends anything.
- Run programs, unless the rpcd rules of the user allow it (`file exec`, package `rpcd-mod-file`).
  Even then there is no standard input, output ends at 256 KiB and must be text.
- Send requests over 64 KiB or wait longer than uhttpd's `script_timeout` (60 seconds).
- Tell which address this computer has from the router's point of view.

## On the router itself: `local`

With `transport = "local"`, openwrtctl runs on the OpenWrt router and gives its commands to the
router's own `/bin/sh`, exactly as it would over SSH, but without a connection, a host key or a
password. Use it from an SSH session on the router, from cron, or as an MCP server there.

- It works only on OpenWrt: `/etc/openwrt_release` must exist. Elsewhere (also on Windows) a
  command that needs the router says so and ends with exit status 2; commands that collect several
  things, such as `status`, say it for each of them and end with 1.
- Run it as root: the settings and most ubus calls need root. `openwrtctl doctor` checks this, the
  `ubus` program and the `ucode` modules.
- Secrets travel as over SSH: through `ucode` on its standard input, never as arguments (see
  above).
- `trust` has nothing to do. `whoami` shows the user, the router's host name and no client address.
- **Changes that can cut access need you.** On the router a "new connection" always works, so it
  proves nothing. A change of anything but `system` and `luci` settings waits up to 180 seconds
  until you have tried a new connection of your own and typed `yes`; anything else brings the old
  settings back. Without a terminal, or with `--no-input`, such changes are refused before anything
  is sent (exit status 3); `--yes` does not answer this question. See [safety.md](safety.md).
- `reboot` and `upgrade install` end openwrtctl as well. They say so and do not wait for the router
  to come back; check afterwards with `openwrtctl status` or `openwrtctl upgrade check`.
- `upgrade install` keeps the image in openwrtctl's memory and once more in `/tmp`, which is memory
  too: it checks before a download that the router has room for both and lets go of its own copy
  before sysupgrade runs. A FILE that is already in `/tmp` is a third copy. The backup it saves
  first is on the router, and the upgrade does not keep it; copy it elsewhere when it asks.
- `service stop dropbear` needs `--force`, and restarting it can end the SSH session that runs
  openwrtctl. `pkg remove` keeps `ucode`, its modules and `openwrtctl` itself.
- The router's programs get openwrtctl's environment without `OPENWRTCTL_PASSWORD`, and no
  terminal: their input is empty, and they run in a process group of their own, so that Ctrl-C
  stops openwrtctl but not a change it is handing over. A program run with `exec` that opens
  `/dev/tty` to ask something (such as `passwd`) is therefore stopped by the system until the time
  limit ends it; give such a program its input on stdin, or run it yourself.
- Connecting with `ssh` from the router to itself (`setup 127.0.0.1`) works, but changes that can
  cut access then also wait for you, as with `local`, and `setup` points to `setup --local`.

## `[security]`

| Key | Default | Meaning |
|---|---|---|
| `allowed_networks` | `[]` | Networks sign-ins are expected from. Empty: every private address |
| `accepted` | `[]` | Open ports, port forwards or audit items that are intended |

## `[alert]`

| Key | Default | Meaning |
|---|---|---|
| `webhook_file` | `""` | JSON file with `url` and `header` |
| `min_free_percent` | `10` | Warn when less of the flash overlay or the memory is free |
| `max_celsius` | `90` | Warn above this temperature |
| `known_clients` | `[]` | Known MAC addresses. Empty: new clients are not reported |

## Raw access

`openwrtctl ubus call OBJECT METHOD KEY=VALUE..` sends methods that are known to only read. Others
need `--write` and a confirmation. Values that look like secrets are shown as `***`. To pass a
password, use `--json-args -` and standard input, so that it does not show up in your own process
list.

`openwrtctl exec -- PROGRAM ARGS..` always asks first, because any program can change the router. Its
exit status is the program's, so 1 to 8 can come from either. Local standard input is not passed on.

## Exit status

| | |
|---|---|
| 0 | Done |
| 1 | Failed, or the result needs attention |
| 2 | Wrong usage or configuration |
| 3 | A value or a confirmation is missing and nobody can be asked |
| 4 | Sign-in rejected |
| 5 | Permission denied |
| 6 | The router cannot be reached |
| 7 | Its host key or certificate changed |
| 8 | The change was undone |
