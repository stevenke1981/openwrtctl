# OpenWrt packages

Packages that put openwrtctl on the router itself, where it runs its commands with the router's own
shell (`transport = "local"`: no SSH, no password).

| OpenWrt | Package manager | File |
|---|---|---|
| 24.10 | opkg | `openwrtctl_VERSION-rN_ARCH.ipk` |
| 25.12 | apk (apk-tools v3) | `openwrtctl-VERSION-rN_ARCH.apk` |

Each package holds two files:

- `/usr/bin/openwrtctl`: one static musl binary; it loads no library.
- `/etc/openwrtctl/config.toml`: a configuration file (conffile) with `transport = "local"`. openwrtctl
  reads it when there is no `--config`, no `OPENWRTCTL_CONFIG` and no `~/.config/openwrtctl/config.toml`.

The packages depend on `ucode`, `ucode-mod-fs` and `ucode-mod-ubus` (the local transport sends calls
that carry secrets through ucode and refuses them without these) and `ca-bundle` (the certificate
authorities for HTTPS: firmware downloads, webhooks). All four are part of the standard images of
24.10 and 25.12.

## Which file for which router

The router tells its package architecture:

```console
root@OpenWrt:~# . /etc/openwrt_release; echo $DISTRIB_ARCH
mipsel_24kc
```

[`arches.txt`](arches.txt) lists which binary goes into which architecture, and why:

| Binary (Rust target) | OpenWrt architectures |
|---|---|
| `x86_64-unknown-linux-musl` | `x86_64` |
| `i686-unknown-linux-musl` | `i386_pentium4` |
| `aarch64-unknown-linux-musl` | `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`, `aarch64_generic` |
| `armv7-unknown-linux-musleabihf` | `arm_cortex-a5_vfpv4`, `arm_cortex-a7_neon-vfpv4`, `arm_cortex-a7_vfpv4`, `arm_cortex-a8_vfpv3`, `arm_cortex-a9_neon`, `arm_cortex-a9_vfpv3-d16`, `arm_cortex-a15_neon-vfpv4` |
| `armv7-unknown-linux-musleabi` | `arm_cortex-a7`, `arm_cortex-a9` |
| `armv5te-unknown-linux-musleabi` | `arm_arm926ej-s`, `arm_xscale`, `arm_arm1176jzf-s_vfp` |
| `mips-unknown-linux-musl` | `mips_24kc`, `mips_4kec` (24.10 only) |
| `mipsel-unknown-linux-musl` | `mipsel_24kc`, `mipsel_24kc_24kf`, `mipsel_74kc` |

There is no package for `i386_pentium-mmx` (no SSE2, which the TLS library needs), `mips_mips32` and `mipsel_mips32` (their CPUs cannot run the MIPS32r2 binary),
nor for `arm_fa526`, `armeb_xscale`, `mips64*`, `powerpc*`, `riscv64*` and `loongarch64_generic`.

## Install

Copy the file for your release and architecture to the router and install it. The packages are not
signed, so apk needs `--allow-untrusted`.

```console
$ scp -O openwrtctl_0.2.0-r1_mipsel_24kc.ipk root@192.168.1.1:/tmp/
root@OpenWrt:~# opkg install /tmp/openwrtctl_0.2.0-r1_mipsel_24kc.ipk          # 24.10
root@OpenWrt:~# apk add --allow-untrusted /tmp/openwrtctl-0.2.0-r1_mipsel_24kc.apk   # 25.12
root@OpenWrt:~# openwrtctl --version
```

`scp -O` uses the old SCP protocol, which works without an SFTP server on the router. If one of the
dependencies is missing, run `opkg update` or `apk update` first, so that the package manager can
fetch it.

The same command installs a newer version over an older one. Your changes to
`/etc/openwrtctl/config.toml` stay; when the new package brings a different file, opkg puts it next to
yours as `config.toml-opkg` and apk as `config.toml.apk-new`. Remove the package with
`opkg remove openwrtctl` or `apk del openwrtctl`; both leave a changed `config.toml` in place.

A sysupgrade backup includes `config.toml` when you have changed it, as for every conffile. The
package itself is not part of the new firmware: install it again after a sysupgrade.

## Build

`build-packages.sh` packs a binary that is already built; it does not compile and does not need the
OpenWrt SDK.

```text
build-packages.sh --binary PATH --target RUST_TARGET --version X.Y.Z --release N
                  --arch OPENWRT_ARCH [--arch ...] --format ipk|apk|both --out DIR
```

```sh
cargo build --locked --profile router --no-default-features --features ring \
  --target aarch64-unknown-linux-musl
export APK=$(packaging/openwrt/get-apk-tools.sh)   # only for .apk
packaging/openwrt/build-packages.sh \
  --binary target/aarch64-unknown-linux-musl/router/openwrtctl \
  --target aarch64-unknown-linux-musl --version 0.2.0 --release 1 \
  --arch aarch64_cortex-a53 --arch aarch64_cortex-a72 --arch aarch64_cortex-a76 --arch aarch64_generic \
  --format both --out dist
```

- **mips and mipsel** are tier 3 targets: they need nightly and `-Z build-std`, and unlike the other
  musl targets they link dynamically by default (`crt_static_default` is not set in their rustc
  target spec). Build them with `-C target-feature=+crt-static`, e.g.
  `CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"`.
- `--target` is the Rust target the binary was built for, and every `--arch` must be on its line in
  `arches.txt`. One binary goes into one package per architecture.
- The binary must be a static ELF file for that target. The script reads its ELF header and refuses
  a wrong class (32/64-bit), byte order or machine, a soft-float binary for an `eabihf` target and
  the other way round, MIPS code newer than MIPS32r2 (64-bit, release 6), and a binary with a
  `PT_INTERP` program header (dynamically linked).
- `--version` is the version from `Cargo.toml` (digits and dots); the package version is
  `VERSION-rRELEASE`, as OpenWrt's own packages have it. Raise `--release` for a new package of the
  same program version.
- Every time stamp in the packages is `SOURCE_DATE_EPOCH` (default: the time of the last git commit).
  The same input gives the same `.ipk`; for `.apk` this has not been checked.
- `.ipk`: GNU tar and gzip, on Linux or in Git Bash on Windows. The layout is the one of OpenWrt's
  `scripts/ipkg-build`: a gzip'd tar with `./debian-binary`, `./data.tar.gz`, `./control.tar.gz`, owner
  0:0, and the `control`, `conffiles`, `postinst` and `prerm` that `include/package-pack.mk` writes.
- `.apk`: Linux only. It calls `apk mkpkg` with the fields, scripts (`post-install`, `post-upgrade`,
  `pre-deinstall`) and files under `/lib/apk/packages/` (`openwrtctl.list`, `.conffiles`,
  `.conffiles_static`) that `include/package-pack.mk` of OpenWrt 25.12 uses. `apk mkpkg` records file
  owners, so it runs as root or under `fakeroot`.

`tests/test-build-packages.sh` checks which binaries and architectures `build-packages.sh` accepts and
refuses, with small made-up ELF files (`.ipk` only, so it also runs in Git Bash).

`get-apk-tools.sh` builds apk-tools 3.0.5 (the version OpenWrt 25.12 uses) from its git tag, checks
the commit, installs missing build tools with `apt-get` (through `sudo`), and prints the path of
`apk`. It keeps the build in `~/.cache/openwrtctl/` for the next run.

## Test in a container

`test-install.sh` runs inside an OpenWrt root file system (Docker images `openwrt/rootfs`; CI runs it for
x86_64 and, under qemu, aarch64_generic, on 24.10 and 25.12; see `.github/workflows/router.yml`). It needs two packages of the same build with different release numbers. It installs
the first, checks the binary, the conffile and `openwrtctl config path`, changes `config.toml`,
upgrades to the second, checks that the change stayed and that `sysupgrade -l` lists the file, then
removes the package. A check that cannot run in the container is reported as SKIPPED and fails the
script, unless `OPENWRTCTL_ALLOW_SKIP=1`; then the last line says `PASSED (skipped: ...)`.

```sh
for release in 1 2; do
  packaging/openwrt/build-packages.sh --binary target/x86_64-unknown-linux-musl/router/openwrtctl \
    --target x86_64-unknown-linux-musl --version 0.2.0 --release $release --arch x86_64 \
    --format both --out dist
done
docker run --rm -v "$PWD:/w" -w /w openwrt/rootfs:x86-64-24.10.8 sh packaging/openwrt/test-install.sh \
  dist/openwrtctl_0.2.0-r1_x86_64.ipk dist/openwrtctl_0.2.0-r2_x86_64.ipk
docker run --rm -v "$PWD:/w" -w /w openwrt/rootfs:x86-64-25.12.6 sh packaging/openwrt/test-install.sh \
  dist/openwrtctl-0.2.0-r1_x86_64.apk dist/openwrtctl-0.2.0-r2_x86_64.apk
```

## Limits

- **Not signed.** apk needs `--allow-untrusted`. Check the SHA-256 of the file against the release
  page before you install it.
- **Not in the OpenWrt feeds.** `opkg upgrade` and `apk upgrade` do not find new versions; install
  the new file by hand. Images from the Firmware Selector or Attended Sysupgrade cannot include it.
- **Size.** The package holds one static binary of 4 to 6 MB (MIPS is the largest). Check the free space first
  with `df -h /overlay`.
- **Not tested on routers.** Nothing here has run on real hardware. CI installs, upgrades and removes the
  x86_64 and aarch64_generic packages in OpenWrt containers; the binaries of the other architectures
  only ran `openwrtctl --version` under qemu-user.
