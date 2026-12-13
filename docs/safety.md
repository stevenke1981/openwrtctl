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
   ones, and confirms. When it runs on the router itself, a person confirms instead; see below.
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
| The watchdog is killed | procd starts it again after a second; it continues with the same deadline. procd stops doing so after 10 restarts within an hour; the unconfirmed settings then stay active until `openwrtctl` asks to cancel, which it does 20 seconds after the deadline while it waits, or until the next run, or a restart of the router. Both restore the old settings. |
| The watchdog is stopped on purpose | It restores the old settings first. |
| A service hangs while reloading | It is never confirmed. When restoring, a reload that hangs for 30 seconds is killed, because procd runs one reload at a time. If `network`, `firewall` or `dropbear` still hang after that, the router restarts. |
| The flash is full | Checked before; if writing fails anyway, the old settings return. |
| Two runs at the same time | The second is refused until the first is finished. A lock left by a crash does not exist: the kernel releases it. If the watchdog is gone for good, the next run restores the old settings two minutes after the deadline, before it starts its own change. |
| The connection could not be made, or the transport cannot send the change | Reported at once (exit status 6); nothing was sent, so there is nothing to wait for or to restore. |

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
  address first, connect to it, then remove the old one. When it cannot be told through which
  interface this connection comes (see `net down` below), only the address `openwrtctl` connects
  to is checked, and the rollback covers the rest.

## What it does not protect against

- **Commands outside of the settings** have no rollback: `net up`, `net down`, `service stop`,
  `service disable` (and the other `service` actions), `backup restore`, `exec`, writing `ubus`
  calls, packages, upgrades and `reboot`. `backup restore` replaces the settings on flash at once.
- **`net down`** refuses to stop the interface this connection uses. It also refuses, unless
  `--force` is given, when that cannot be told: the computer has a link-local address (`fe80::`,
  `169.254.`), which can be on any interface; it has a private address outside of the router's
  networks, so it comes through another router; it connects through a tunnel or proxy on the
  router; or the router does not say from which address. Only a public address that is in none of
  the router's networks is taken to come through the default route.
- **Damage that shows later**: a setting that only fails after the confirmation, such as after the
  next restart or when a lease runs out.
- **Others at the same moment**: while a change waits, saving the same file in LuCI or with
  `uci commit` fails, and that program may drop what it had staged.
- **Reachability for others**: the check proves that *this* computer can sign in. On the router
  itself it is your word that you could.

## On the router itself (`local`)

When openwrtctl runs on the router (`transport = "local"`), there is no connection: a "new
connection" is just another shell on the same system and always works, whatever the change did to
addresses, firewall rules, Wi-Fi or the SSH server. It proves nothing, so openwrtctl never confirms
such a change by itself there:

- A change of any configuration except `system` and `luci` counts as one that can cut access.
- The router waits at least 180 seconds for the confirmation instead of 90.
- When the new settings are active and read back as expected, openwrtctl asks in the terminal. You
  open a **new** connection to the router (a new SSH session, or LuCI in a new browser tab) and type
  `yes` only if it works. The session that runs openwrtctl does not count: an open connection can
  keep working after a firewall change that blocks new ones.
- Anything but `yes`, or no answer in time, cancels the change at once and the old settings return.
  If the change ends your session, openwrtctl usually ends with it, nobody confirms, and the router restores
  the old settings by itself, as in the table above.
- Without a terminal, with `--no-input` or from cron, such a change is refused before
  anything is sent (exit status 3). `--yes` answers the questions before a change, never this one.
  Changes of `system` and `luci` settings are confirmed as usual.

The same holds over SSH when the connection comes from the router itself: from `127.0.0.1`, `::1`
or one of the router's own addresses. openwrtctl checks that before it sends a change.

Input typed before the question does not answer it: on Linux and other Unix systems openwrtctl
discards what is waiting in the terminal when it asks, and it ignores a line that arrives within
1.5 seconds of the question. Input from a pipe or a file never answers it, because the question is
only asked in a terminal. A program that drives a terminal (`expect`, a pseudo-terminal) can still
type `yes`; that is not prevented.

This proof is weaker than the one over SSH: openwrtctl cannot check that you really tried a new
connection, it can only ask. Changing `dropbear` settings from an SSH session can end that session,
and openwrtctl with it, before you can answer; such a change then always rolls back. Make it from
another computer, or run openwrtctl in `screen` or `tmux`.

`reboot`, `upgrade install` and `backup restore` end openwrtctl too when the router restarts. They
say so and do not report a failure because of it.

## Why not rpcd's own rollback

LuCI uses `uci apply` with a rollback timer. It saves the new settings to flash first and keeps the
timer and the old files in memory, so a router that restarts while it waits comes up with the
unconfirmed settings. A restart of `rpcd` loses the timer too. It also needs a login session, which
does not exist over SSH.

The watchdog runs under procd and not as a child of the SSH session because recent versions of procd
end all processes a service has started when that service restarts, and changing `dropbear` or
`uhttpd` restarts the one that carries the connection.

## Requirements

Root access over SSH, or openwrtctl running as root on the router, and the programs `sh`, `uci`,
`ubus`, `mount`, `umount`, `flock`, `pgrep`, `cmp`, `awk` and `df`, which are all in a default
OpenWrt image. The change and the script travel on stdin, which the HTTP API cannot pass on: over
HTTP, settings can be shown but not changed.
