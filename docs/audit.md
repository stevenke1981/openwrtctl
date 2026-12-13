# Audit

`openwrtctl audit` reads the router's settings and says what is risky. It changes nothing.
`openwrtctl audit fix` repairs what has one right answer.

```
openwrtctl audit
openwrtctl audit --only firewall,wifi-wps
openwrtctl audit --skip release
openwrtctl audit fix --dry-run
openwrtctl audit fix
```

The exit status is 1 when any item failed, warns or could not be checked (`skip`), unless you
accepted it. The last line says how many items were not checked.

## Results

| Result | Meaning |
| --- | --- |
| `pass` | Checked, and nothing is wrong |
| `info` | For you to judge; there is no right answer |
| `warn` | Risky, but there can be a good reason |
| `fail` | Should be repaired |
| `skip` | Could not be checked. This is **not** a pass; the reason is shown |

An item only passes when its settings are in use. Firewall items pass only when the rules that are
loaded (`nft list ruleset`) match the settings, so a stopped firewall never looks safe. Rules of
other tables that forward ports, such as those of Docker, make the firewall items `skip`: firewall4
lets such connections through as soon as it has one port forward of its own. Settings with unsaved
changes do not pass either. On a router with the old fw3 (iptables) firewall the running rules
cannot be compared, so the firewall items are `skip` there. Over the HTTP connection the running rules often cannot be read; the
firewall items are then `skip`.

## Items

| Group | Items |
| --- | --- |
| `release` | `release-support`, `release-update` |
| `firewall` | `firewall-running`, `firewall-custom`, `wan-input`, `wan-forward`, `wan-lan`, `wan-ssh`, `wan-web`, `wan-dns`, `wan-port`, `port-forward`, `guest-network` |
| `sign-in` | `root-password`, `accounts`, `ssh-password`, `ssh-keys`, `web-https`, `sign-in-failures`, `sign-in-unexpected` |
| `wifi` | `wifi-encryption`, `wifi-mfp`, `wifi-wps`, `wifi-key` |
| `services` | `upnp`, `dns-rebind`, `risky-services`, `startup`, `cron` |

Things to know:

- The internet side is every zone and interface with a default route, with the usual names (`wan`,
  `wan6`, `wwan`, ...) or with a provider's protocol such as PPPoE. IPv4 and IPv6 count the same.
- `release-support`: OpenWrt supports a branch only until the next one is published. Without access
  to `downloads.openwrt.org` this is known only for branches that ended already.
- `firewall-custom`: own nftables rules and include files cannot be judged. Check them yourself.
- An access point behind another router has its default route in the local network. Its open `lan`
  zone is a warning there, because the audit cannot see the firewall of the other router.
- The log is in memory and short. `sign-in-*` say from when it starts. Sign-ins to ubus over HTTP
  that do not go through LuCI are not logged by OpenWrt.
- Passwords and keys are never shown. Arguments in cron jobs and `rc.local` are replaced by `...`,
  because they can be tokens.

## Accepting a finding

```toml
[security]
accepted = [
    "upnp",                  # the whole item
    "port-forward:Game",     # one finding of an item
    "Web server",            # a firewall rule or port forward by its name
]
allowed_networks = ["192.168.1.0/24"]   # where sign-ins are expected from
```

Accepted findings are still listed, but they do not count for the exit status and `audit fix` leaves
them alone. Acceptance is by name: when you change what an accepted rule opens, it stays accepted.

## What `audit fix` changes

It shows every change (old -> new), asks once, applies the changes of each configuration as a whole
and audits again. The router restores the old settings by itself when it cannot be reached with the
new ones.

| Item | Change |
| --- | --- |
| `wan-input`, `wan-forward` | `REJECT` |
| `wan-lan` | the default `forward` becomes `REJECT`, when every zone with devices has its own `forwarding` to the internet and no local network is in no zone |
| `wan-ssh`, `wan-web`, `wan-dns` | rules and forwards for only these ports are switched off, not deleted |
| `dns-rebind` | protection on |
| `upnp` | `secure_mode` on |
| `web-https` | http redirects to https, when https answers |
| `wifi-encryption` | encrypted networks with a usable password get `sae-mixed`, or `psk2` without WPA3 support |
| `wifi-wps` | off |
| `ssh-password` | off |

It never sets or changes a password or Wi-Fi key, and it refuses what your connection depends on:

- Firewall changes need a connection from the local network. They are refused when you come in from
  the internet, through a VPN on the router, or when the router does not say from where.
- Password sign-in over SSH is only switched off when a key is installed and the router's log proves
  that this very connection used one.
- Wi-Fi changes need a cable.
- Rules that open every port or also other ports, belong to every zone or are limited to some
  addresses are left for you to decide: a rule for every port may carry a VPN such as OpenVPN or
  IPsec.
- An open network is never encrypted, even when an old password is still in its settings: its
  devices do not know that password, and it may be open on purpose.
