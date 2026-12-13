# Configuration

Start with one of these. Both test the connection first and save only what worked:

```console
$ openwrtctl setup 192.0.2.1                    # SSH with your own key (recommended)
$ openwrtctl setup 192.0.2.1 --http --keyring   # HTTP API with a password
```

`openwrtctl doctor` checks every step of the connection and says what to do about a problem.
`openwrtctl config path` prints where the file is, `config show` the settings in use, `config init`
writes a file with every key and its default value.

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
| `host` | `""` | Address or host name; with `ssh` also an alias from `~/.ssh/config` |
| `transport` | `"ssh"` | `"ssh"` or `"http"` |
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
