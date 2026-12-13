# Alerts

`openwrtctl alert` looks at the router once and compares it with the last run. Run it on a schedule.

```
openwrtctl alert                 # show problems and what changed since the last run
openwrtctl alert --since 12h     # sign-ins of the last 12 hours
openwrtctl alert --no-update     # do not remember this run
openwrtctl alert --push          # also send what changed to a webhook
```

The exit status is 1 with any critical or warning alert. The first run remembers the present state;
changes are reported from the second one on.

## What is reported

Conditions hold until they are over:

| Code | When |
| --- | --- |
| `wan-down` | No default route. A provider that answers without passing anything on is not noticed |
| `audit` | A failed [audit](audit.md) item that is not accepted |
| `memory-low`, `flash-full` | Less than `alert.min_free_percent` is free |
| `hot` | More than `alert.max_celsius` |
| `failed-sign-ins` | 10 or more within a day |
| `new-release` | A newer stable release (info) |
| `unreachable`, `identity-changed`, `sign-in-rejected` | The connection itself fails |
| `unreadable` | A part could not be checked. Its earlier conditions stay open |
| `audit-incomplete` | Audit items or other conditions could not be checked; it names them. "All clear" is only said when everything was checked |

Events happened once: `restarted`, `wan-address`, `unexpected-sign-in` (outside of
`security.allowed_networks`), `unknown-client` (when `alert.known_clients` is set), `config-changed`
(which file in `/etc/config`, never its content), `log-gap` (the log was too short, so sign-ins may
be missing), `first-run`, `state-damaged`, `push-failed`. When the router's uptime cannot be read, a
restart cannot be ruled out; every sign-in in the log is then reported, some perhaps a second time.

## Configuration

```toml
[alert]
webhook_file = "/home/me/.config/openwrtctl/webhook.json"
min_free_percent = 10
max_celsius = 90
known_clients = ["00:00:5e:00:53:01"]
```

`webhook.json` holds secrets. Let only your own account read it (`chmod 600`):

```json
{"url": "https://example.org/hook", "header": "Authorization: Bearer TOKEN"}
```

`header` can be left out, or be an object with several headers. The address has to be `https://`;
`http://` works for this computer only. Redirects are not followed. Neither the address nor the
header is ever shown.

## Message

A JSON `POST`. Any 2xx status counts as delivered.

```json
{
  "source": "openwrtctl",
  "version": 1,
  "router": "openwrt",
  "time": "2026-12-13T08:00:00Z",
  "level": "critical",
  "text": "openwrt\nNew: CRITICAL wan-down: the router has no internet connection: there is no default route\n",
  "new": [
    {"level": "critical", "code": "wan-down", "subject": "", "kind": "condition",
     "message": "the router has no internet connection: there is no default route"}
  ],
  "events": [],
  "reminders": [],
  "resolved": [],
  "heartbeat": false,
  "open": 1,
  "dropped": 0
}
```

| Field | Content |
| --- | --- |
| `router` | `router.name` from the configuration |
| `level` | The worst of `new`, `events` and `reminders` |
| `text` | The whole message for people; enough for most chat services |
| `new` | Conditions that were not delivered before |
| `events` | Events since the last delivery |
| `reminders` | Critical and warning conditions, every 24 hours |
| `resolved` | Conditions that are over |
| `heartbeat` | `true`: nothing new, sent once a day when nothing else was. If it stays away, the alerts do not work |
| `open` | Number of critical and warning conditions that hold now |
| `dropped` | Events that were lost because more than 500 waited for delivery |

When the delivery fails, everything is kept for the next run. After the first `--push`, runs without
it also keep what they found for the next delivery. A crash right after a delivery can send a message
twice.

## Every 10 minutes

The job needs a connection that asks nothing: an SSH key without a passphrase or in an agent that the
job can reach, or a password from `password_command` or the keyring. Try it once with `--no-input`.

cron (`crontab -e`):

```
*/10 * * * * /usr/local/bin/openwrtctl --no-input alert --push >/dev/null 2>&1
```

systemd, `~/.config/systemd/user/openwrtctl-alert.service`:

```ini
[Service]
Type=oneshot
ExecStart=/usr/local/bin/openwrtctl --no-input alert --push
SuccessExitStatus=1
```

`~/.config/systemd/user/openwrtctl-alert.timer`:

```ini
[Timer]
OnCalendar=*:0/10
Persistent=true

[Install]
WantedBy=timers.target
```

```
systemctl --user enable --now openwrtctl-alert.timer
loginctl enable-linger
```

Windows Task Scheduler, in PowerShell:

```powershell
$action = New-ScheduledTaskAction -Execute "C:\Tools\openwrtctl.exe" -Argument "--no-input alert --push"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "openwrtctl alert" -Action $action -Trigger $trigger -Settings $settings
```

Two runs for the same router never overlap: the second one stops with an error. The state is in
`alert-*.json` in the state folder (`OPENWRTCTL_STATE_DIR` overrides it); delete the file to start
over.
