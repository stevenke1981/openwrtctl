# How a change is applied

A wrong network or firewall setting locks you out of a router. `openwrtctl` therefore never saves a
setting before it has proved, over a new connection, that the router can still be reached with it.
Until then the new settings exist only in the router's memory, and the router itself goes back to
the old ones when nobody confirms. This page describes how, and what it cannot protect against.

## The steps

1. `openwrtctl` reads the affected configuration files, works out what they must contain afterwards,
   shows old and new values and asks. After the answer it reads them again and stops if somebody
   changed them in the meantime.
2. It sends the change and a small script to the router (over stdin: secrets never appear in a
   process list). Under a lock the router copies the files to `/var/run/openwrtctl` (RAM, readable
   by root only) and changes the copies with `uci`.
3. The router's service manager, procd, starts the script as a watchdog. It mounts each changed copy
   over its file (`mount --bind /var/run/openwrtctl/new/network /etc/config/network`) and tells procd
   that these configurations changed, which reloads only the services that use them. The files on
   flash are not touched.
4. When no service is reloading any more, and not before 4 seconds (10 for `network` and `wireless`),
   the watchdog waits for a confirmation. Earlier ones are ignored, because a connection can still
   work thanks to the old settings.
5. `openwrtctl` makes a completely new connection, compares the active settings with the expected
   ones, and confirms.
6. The watchdog writes the new files next to the old ones on flash, calls `sync`, removes the mounts
   and renames the files into place.
7. `openwrtctl` reads everything back again and reports success only if it matches.

Only the watchdog decides between new and old, so a late confirmation and the end of the waiting
time cannot collide. Without a confirmation within the waiting time (90 seconds, 180 for Wi-Fi) it
removes the mounts and reloads the same services again.

## What happens when ...

| Event | Result |
| --- | --- |
| Our connection or our computer dies | The watchdog restores the old settings. |
| The sign-in no longer works, or another device answers | Not confirmed and not retried; the old settings return. |
| The router restarts or loses power before the confirmation | The mounts are gone. It starts with the old settings, which never left the flash. |
| Power fails while the files are renamed (step 6) | Each file is completely old or completely new. A change of several files can be left half done; the settings were confirmed, and the time is a few milliseconds. |
| The watchdog is killed | procd starts it again after a second; it continues with the same deadline. |
| The watchdog is stopped on purpose | It restores the old settings first. |
| A service hangs while reloading | It is never confirmed. When restoring, a reload that hangs for 30 seconds is killed, because procd runs one reload at a time. If `network`, `firewall` or `dropbear` still hang after that, the router restarts. |
| The flash is full | Checked before; if writing fails anyway, the old settings return. |
| Two runs at the same time | The second is refused until the first is finished. A lock left by a crash does not exist: the kernel releases it. If the watchdog is gone for good, the next run restores the old settings two minutes after the deadline. |

If `openwrtctl` cannot find out how it ended, it says so (exit status 6) and names the command that
shows the settings. Restarting the router always ends an unconfirmed change.

## What is on flash

| Moment | `/etc/config/network` on flash | Active |
| --- | --- | --- |
| before | old | old |
| waiting for the confirmation | old | new (RAM) |
| confirmed, writing | old, plus `.network.openwrtctl` (new) | new (RAM) |
| saved | new | new |
| undone | old | old |

A change that nobody confirms never writes to the flash.

## When it refuses

- The same files have changes that somebody staged with `uci` or in LuCI but did not save. They would
  be saved or lost with ours. See `openwrtctl uci changes`.
- A change made in LuCI is waiting for its own confirmation.
- A file is a symbolic link, has something mounted over it, or is overridden in `/var/run/uci`.
- The change takes away the address this connection uses, so nobody could confirm it. Add the new
  address first, connect to it, then remove the old one.

## What it does not protect against

- **Commands outside of the settings**: `net up`, `net down`, `exec`, packages and upgrades have no
  rollback. `net down` refuses to stop the interface this connection uses.
- **Damage that shows later**: a setting that only fails after the confirmation, such as after the
  next restart or when a lease runs out.
- **Others at the same moment**: while a change waits, saving the same file in LuCI or with
  `uci commit` fails, and that program may drop what it had staged.
- **Reachability for others**: the check proves that *this* computer can sign in.

## Why not rpcd's own rollback

LuCI uses `uci apply` with a rollback timer. It saves the new settings to flash first and keeps the
timer and the old files in memory, so a router that restarts while it waits comes up with the
unconfirmed settings. A restart of `rpcd` loses the timer too. It also needs a login session, which
does not exist over SSH.

The watchdog runs under procd and not as a child of the SSH session because recent versions of procd
end all processes a service has started when that service restarts, and changing `dropbear` or
`uhttpd` restarts the one that carries the connection.

## Requirements

Root access and the programs `sh`, `uci`, `ubus`, `mount`, `umount`, `flock`, `pgrep`, `cmp`, `awk`
and `df`, which are all in a default OpenWrt image. Over HTTP the account must be allowed to run
programs (`file exec`); without that, settings can be shown but not changed.
