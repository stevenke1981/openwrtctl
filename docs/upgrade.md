# Firmware upgrades

```
openwrtctl upgrade check                     # is there something newer? exit status 1 if so
openwrtctl upgrade install --dry-run         # check everything, change nothing
openwrtctl upgrade install                   # back up, check, install, wait
openwrtctl upgrade install --with-packages   # the same, with an image that has your packages
```

`upgrade download` only fetches the image. `upgrade install FILE` uses one you already have.

## What has to be true before anything is installed

Each point stops the upgrade with a reason. `--force` opens only the first one.

1. The router runs a release of OpenWrt and the image is one, not a snapshot or a fork.
2. The image names exactly the `board_name` and the target of the router in its metadata. Files
   without this metadata (factory and recovery images, x86 disk images) are refused.
3. The release is not older and at most one branch newer. From 23.05 to 25.12, install 24.10 first.
   Without `--version`, the right step is chosen.
4. `compat_version` of the router and the image are the same. Otherwise OpenWrt reports "Image
   version mismatch": the settings or the flash layout do not fit. That needs a reset or a special
   procedure, which is described on the page of the model at openwrt.org.
5. The SHA-256 of a download matches `profiles.json` on downloads.openwrt.org, loaded over HTTPS;
   the size is compared too where the list gives one (since 25.12). A file from your disk has to
   be listed there as a sysupgrade image (by its checksum); for any other file give the checksum
   from its source with `--sha256`. The image is the one for the file system the router runs from
   (`rootfs_type`: squashfs, or ext4 on some boards with an SD card or a disk); when there is none
   for it, or the router does not say, the upgrade stops.
6. The router has enough free memory for the image.
7. No settings change waits for its confirmation (see [safety.md](safety.md)): the upgrade would
   keep the unconfirmed settings for good. This is checked before you are asked and again right
   before the image is installed; wait until the change is confirmed or undone (at most three
   minutes), and see the active settings with `openwrtctl uci show`.
8. You confirm. Model, releases, image and lost packages are shown first.
9. A new backup of the settings is complete and saved on this computer.
10. The router calculates the same SHA-256 after the upload.
11. `sysupgrade -T` and `validate_firmware_image` on the router accept the image.

`sysupgrade -F` is never used, and the settings are always kept. When `sysupgrade` refuses and the
old firmware still runs, the uploaded image is removed from `/tmp`; when the connection failed
before anything reached the router, nothing was installed and nothing is waited for.

The checksum list itself is trusted because of HTTPS; its `usign` signature is not checked.

## Packages

A standard image has only OpenWrt's default packages. The ones you added are gone afterwards; their
names are shown before and saved in the description next to the backup.

With `--with-packages`, OpenWrt's service at <https://sysupgrade.openwrt.org> builds an image that
has them. The model, the release and the names of the packages you added and removed are sent there.
Nothing is sent without this option.

## Backups

`backup create` and the backups before a restore or an upgrade hold the lock of the settings
watchdog while `sysupgrade -b` runs, so no settings change can start meanwhile, and they are
refused while one waits for its confirmation. `backup restore` refuses the same way, and refuses a
backup of another model (`board_name`) or another `compat_version` unless `--force` is given:
restored settings are not undone automatically.

Automatic backups are in the folder `backups` of the state directory: on Windows below
`%LOCALAPPDATA%\openwrtctl`, on Linux below `~/.local/share/openwrtctl`, or in
`$OPENWRTCTL_STATE_DIR`. They contain passwords and private keys and can only be read by you. They
are never deleted automatically.

## When the router does not come back

1. Wait 10 more minutes, and do not cut the power while LEDs blink.
2. Try `192.168.1.1`: without the old settings the router has this address and no password.
3. Start the router in
   [failsafe mode](https://openwrt.org/docs/guide-user/troubleshooting/failsafe_and_factory_reset).
4. Follow the recovery procedure on the [page of your model](https://openwrt.org/toh/start).

## How long a release is supported

Since 8 December 2026 only the newest branch gets security fixes, until the next one is released
([announcement](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December.txt)). 24.10
ended in September 2026; the end of 25.12 is expected in February 2027.
