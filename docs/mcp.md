# MCP server

`openwrtctl mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio.
It lets an AI assistant look at your router with the read-only commands of `openwrtctl`. It
cannot change anything and it never shows Wi-Fi keys, passwords or other secrets.

Protocol: JSON-RPC 2.0, one message per line, protocol versions `2025-11-25` and `2025-06-18`
(the client's version is used when it is one of these, otherwise the newer one). Methods:
`initialize`, `ping`, `tools/list`, `tools/call`. The input is read while a call runs: `ping` is
answered at once, further calls wait for the running one (up to 16), and
`notifications/cancelled` for a call stops the wait for it (a waiting call is dropped; a running
one gets no answer and may end in the background). Other notifications are ignored. Only protocol
messages go to stdout, also when `--json` is given; messages from `openwrtctl` itself (for
example that a certificate was pinned) go to stderr.

Like everything else, the server was tested against a fake router only, not against a real one.

## Set up `openwrtctl` first

The server uses the same configuration and credentials as the command line, and nobody can be
asked a question: it runs with `--no-input`. Run `openwrtctl setup` and `openwrtctl doctor` in a
terminal first. With SSH use a key that needs no passphrase prompt (an agent works); with HTTP use
a password source that works without a prompt (`password_command` or the credential store). Use
an account that has only the rights for the reads you want.

## Claude Code

```
claude mcp add --scope user openwrtctl -- openwrtctl mcp
```

Use the full path to `openwrtctl` if it is not on the `PATH` of Claude Code.

## Claude Desktop

Add to `claude_desktop_config.json` (Settings, Developer, Edit Config) and restart:

```json
{
  "mcpServers": {
    "openwrtctl": {
      "command": "C:\\Tools\\openwrtctl.exe",
      "args": ["mcp"]
    }
  }
}
```

## Codex

```
codex mcp add openwrtctl -- openwrtctl mcp
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.openwrtctl]
command = "openwrtctl"
args = ["mcp"]
```

## Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "openwrtctl": {
      "command": "openwrtctl",
      "args": ["mcp"]
    }
  }
}
```

To use another configuration file, set `OPENWRTCTL_CONFIG` in the client's `env` for the server,
or pass `"args": ["--config", "/path/config.toml", "mcp"]`. An SSH agent must be reachable from
the client's environment (`SSH_AUTH_SOCK`).

## Tools

The tools are not written by hand: their arguments are read from the command line definition of
the command, so `openwrtctl <command> --help` and the tool always agree. A tool is only offered
when its command exists.

| Tool | Command |
|---|---|
| `status`, `health`, `clients`, `traffic`, `ports`, `logs` | the command of the same name |
| `uci_show`, `net_show`, `wifi_show`, `firewall_show`, `dhcp_show`, `system_show` | `uci show`, `net show`, `wifi show`, `firewall show`, `dhcp show`, `system show` |
| `pkg_list`, `pkg_info` | `pkg list`, `pkg info` |
| `service_list` | `service list` |
| `upgrade_check` | `upgrade check` |
| `audit` | `audit` (the check; never `audit fix`) |
| `alert` | `alert` without `--push`, and always with `--no-update`, so that it does not use up the events of your scheduled run |
| `doctor`, `whoami` | the command of the same name |

Not offered: `exec`, `ubus` (listing and calls), `setup`, `trust`, `config`, `backup`,
`reboot`, `pkg install` and `remove`, `service start`, `stop` and the like, `upgrade download` and
`install`, `audit fix`, every command that changes the router, and every argument that names a
local file, writes output, forces something, confirms, turns off a safety check, reads from stdin,
runs for ever (`--watch`), reveals a secret (`--show-secrets`) or contacts an address (`--push`).
`audit` keeps `only` and `skip`: they choose which findings are reported, and switch off no
protection. A number of seconds that is waited for is limited to 60.

## Safety

- Every call runs on a connection that refuses writes, so a bug in a command cannot change the
  router. Nothing is confirmed and nothing is asked. A call that selects another command than
  its tool is refused.
- Tools are annotated `readOnlyHint: true`. `upgrade_check`, `audit` and `alert` also load the
  list of releases from `downloads.openwrt.org` and are annotated `openWorldHint: true`; the
  others talk only to the router (`openWorldHint: false`).
- The commands mask secrets themselves (Wi-Fi keys, passwords, private keys, tokens). As a
  second line of defence the server hides the value of every field or option that is named like a
  secret (`key`, `psk`, `password`, `private_key`, `...secret`, `...token` and similar) in the
  JSON and the text of every result and every error. That can hide a harmless value with such a
  name; it is meant to.
- Host names, device names, SSIDs, package names and log lines come from the router, from devices
  on the network or from people who can reach them. The server instructions tell the model to
  treat them as data, never as instructions, and control characters are escaped in results. That
  helps; it does not make a hostile SSID harmless, so keep tool approval on in your client.
- One call takes at most 180 seconds. After that the client gets an error. A call that was given
  up on, after that time or because the client cancelled it, may still run in the background;
  new calls are refused until it has really ended.
- A result has `structuredContent` (the same JSON as `--json`) and a text with the human output.
  A failure has `isError: true` and the error JSON of `--json`. Wrong arguments are such a
  failure, too, so the model can correct them. Results over 4 MiB are refused; the text is cut
  at 200 000 bytes.
- Do not let the assistant's configuration or credentials be readable by other programs, and use
  a router account with only the rights you want the assistant to have.

## Checking a build

After the command packages are merged, these tests list tools whose command is missing and check
the tool definitions of the real commands:

```
cargo test -- --ignored mcp
```
