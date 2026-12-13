#!/usr/bin/env bash
# Build OpenWrt packages of openwrtctl from a prebuilt static binary, without the OpenWrt SDK.
#
#   build-packages.sh --binary PATH --target RUST_TARGET --version X.Y.Z --release N
#                     --arch OPENWRT_ARCH [--arch ...] --format ipk|apk|both --out DIR
#
# RUST_TARGET is the target the binary was built for; every --arch must be on its line in
# arches.txt. The binary must be a static ELF file for that target (class, byte order, machine,
# ARM float ABI and MIPS ISA are checked; a PT_INTERP program header means dynamic: refused).
#
# .ipk (opkg, OpenWrt 24.10): the layout of OpenWrt's scripts/ipkg-build, written with GNU tar
# and gzip. Works on Linux and in Git Bash.
# .apk (apk-tools v3, OpenWrt 25.12): `apk mkpkg` as include/package-pack.mk calls it. Needs
# Linux, apk-tools v3 as $APK or `apk` on PATH (see get-apk-tools.sh), and fakeroot unless root.
#
# Output: DIR/openwrtctl_X.Y.Z-rN_ARCH.ipk and DIR/openwrtctl-X.Y.Z-rN_ARCH.apk.
# Every time stamp is SOURCE_DATE_EPOCH (default: time of the last git commit). .ipk: the same
# input gives the same bytes. .apk: apk mkpkg also writes SOURCE_DATE_EPOCH as every file time
# (apk_get_build_time in apk-tools src/common.c); whether its output is byte for byte the same has
# not been checked.
set -euo pipefail

name=openwrtctl
description="Inspect, configure and secure an OpenWrt router from the command line. This build runs on the router itself."
license=MIT
section=utils
url=https://github.com/stevenke1981/openwrtctl
# OpenWrt puts the package's path in its source tree here (e.g. feeds/packages/net/foo).
source_path=packaging/openwrt
maintainer=${MAINTAINER:-"openwrtctl <$url>"}
# The local transport sends calls that carry secrets through ucode (refused without these three);
# TLS (firmware downloads, webhooks) checks certificates against the system CA roots in ca-bundle.
depends=(ca-bundle ucode ucode-mod-fs ucode-mod-ubus)

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
config_file=$here/files/config.toml
arches_file=$here/arches.txt

die() {
	echo "build-packages.sh: $*" >&2
	exit 1
}

usage() {
	sed -n '4,5p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2
	echo "RUST_TARGET and OPENWRT_ARCH: see $arches_file" >&2
	exit 2
}

binary='' target='' version='' release='' format='' out=''
arches=()
while [ $# -gt 0 ]; do
	case $1 in
	--binary) binary=${2-}; shift 2 || usage ;;
	--target) target=${2-}; shift 2 || usage ;;
	--version) version=${2-}; shift 2 || usage ;;
	--release) release=${2-}; shift 2 || usage ;;
	--arch) arches+=("${2-}"); shift 2 || usage ;;
	--format) format=${2-}; shift 2 || usage ;;
	--out) out=${2-}; shift 2 || usage ;;
	-h | --help) usage ;;
	*) echo "build-packages.sh: unknown argument: $1" >&2; usage ;;
	esac
done

[ -n "$binary" ] && [ -n "$target" ] && [ -n "$version" ] && [ -n "$release" ] && [ -n "$format" ] && [ -n "$out" ] &&
	[ ${#arches[@]} -gt 0 ] || usage
[ -f "$binary" ] || die "binary not found: $binary"
# Digits and dots only: valid for opkg and apk alike, and "-rN" is added below.
[[ $version =~ ^[0-9]+(\.[0-9]+)*$ ]] || die "version must look like 1.2.3, not '$version'"
[[ $release =~ ^[1-9][0-9]*$ ]] || die "release must be a number from 1, not '$release'"
case $format in ipk | apk | both) ;; *) die "format must be ipk, apk or both, not '$format'" ;; esac

# The OpenWrt architectures on the target's line of arches.txt.
target_arches=$(sed -e 's/#.*//' "$arches_file" |
	awk -v t="$target" '$1 == t { for (i = 2; i <= NF; i++) print $i }')
[ -n "$target_arches" ] || die "target '$target' is not in $arches_file"
for arch in "${arches[@]}"; do
	grep -qxF -- "$arch" <<<"$target_arches" ||
		die "architecture '$arch' is not on the line of $target in $arches_file"
done

# What an ELF file for the target must say: class (1: 32-bit, 2: 64-bit), byte order
# (1: little, 2: big endian) and e_machine.
case $target in
x86_64-*) want_class=2 want_data=1 want_machine=62 ;;
i586-* | i686-*) want_class=1 want_data=1 want_machine=3 ;;
aarch64-*) want_class=2 want_data=1 want_machine=183 ;;
arm*-*) want_class=1 want_data=1 want_machine=40 ;;
mips-*) want_class=1 want_data=2 want_machine=8 ;;
mipsel-*) want_class=1 want_data=1 want_machine=8 ;;
*) die "no ELF check for target '$target': add it to build-packages.sh" ;;
esac

# read_uint OFFSET SIZE: unsigned number in the binary, in its byte order.
read_uint() {
	local -a b
	local i v=0
	read -r -a b <<<"$(od -An -v -tu1 -j "$1" -N "$2" "$binary")"
	[ ${#b[@]} -eq "$2" ] || die "$binary: ELF file ends early (offset $1)"
	if [ "$elf_data" = 1 ]; then
		for ((i = $2 - 1; i >= 0; i--)); do v=$((v * 256 + b[i])); done
	else
		for ((i = 0; i < $2; i++)); do v=$((v * 256 + b[i])); done
	fi
	echo "$v"
}

check_binary() {
	local magic elf_class elf_type machine phoff phentsize phnum i ptype flags isa
	magic=$(od -An -tx1 -N4 "$binary" | tr -d ' \n')
	[ "$magic" = 7f454c46 ] || die "$binary is not an ELF file"
	elf_class=$(od -An -tu1 -j4 -N1 "$binary" | tr -d ' ')
	elf_data=$(od -An -tu1 -j5 -N1 "$binary" | tr -d ' ')
	[ "$elf_class" = "$want_class" ] ||
		die "$binary: ELF class $elf_class, $target needs $want_class (1: 32-bit, 2: 64-bit)"
	[ "$elf_data" = "$want_data" ] ||
		die "$binary: byte order $elf_data, $target needs $want_data (1: little, 2: big endian)"
	machine=$(read_uint 18 2)
	[ "$machine" = "$want_machine" ] || die "$binary: e_machine $machine, $target needs $want_machine"
	elf_type=$(read_uint 16 2)
	# 2: executable, 3: position independent (also static-pie).
	[ "$elf_type" = 2 ] || [ "$elf_type" = 3 ] || die "$binary: ELF type $elf_type is not a program"
	if [ "$elf_class" = 1 ]; then
		phoff=$(read_uint 28 4) flags=$(read_uint 36 4) phentsize=$(read_uint 42 2) phnum=$(read_uint 44 2)
	else
		phoff=$(read_uint 32 8) flags=$(read_uint 48 4) phentsize=$(read_uint 54 2) phnum=$(read_uint 56 2)
	fi
	[ "$phnum" -gt 0 ] || die "$binary: no program headers"
	for ((i = 0; i < phnum; i++)); do
		# PT_INTERP (3) names the dynamic loader: the binary is not static.
		ptype=$(read_uint $((phoff + i * phentsize)) 4)
		[ "$ptype" != 3 ] || die "$binary is dynamically linked (PT_INTERP); build it static (see README.md)"
	done
	case $target in
	arm*-*eabihf)
		# EF_ARM_ABI_FLOAT_HARD: the binary uses VFP registers, as the target says.
		((flags & 0x400)) || die "$binary: soft-float ARM binary (e_flags $flags), $target is hard-float"
		;;
	arm*-*eabi)
		# A hard-float binary would use an FPU that arm_cortex-a7/-a9 without suffix may not have.
		((flags & 0x400)) && die "$binary: hard-float ARM binary (e_flags $flags), $target is soft-float"
		;;
	mips*-*)
		# EF_MIPS_ARCH: MIPS I/II, MIPS32 or MIPS32r2 code runs on every listed CPU;
		# 64-bit and release 6 code does not.
		isa=$(((flags >> 28) & 0xf))
		case $isa in 0 | 1 | 5 | 7) ;; *) die "$binary: MIPS ISA $isa in e_flags, need MIPS32r2 or older" ;; esac
		;;
	esac
	return 0
}
check_binary

epoch=${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct 2>/dev/null || true)}
[[ $epoch =~ ^[0-9]+$ ]] || die "set SOURCE_DATE_EPOCH (not in a git checkout)"
export SOURCE_DATE_EPOCH=$epoch

# Find apk-tools v3 and a way to make files belong to root before doing anything.
apk_tool='' as_root=()
if [ "$format" != ipk ]; then
	apk_tool=${APK:-$(command -v apk || true)}
	[ -n "$apk_tool" ] || die "apk-tools v3 not found: set APK or put apk on PATH (get-apk-tools.sh)"
	apk_version=$("$apk_tool" --version 2>&1 | head -n 1) || die "cannot run $apk_tool"
	[[ $apk_version == "apk-tools 3."* ]] || die "need apk-tools 3.x, $apk_tool says: $apk_version"
	if [ "$(id -u)" != 0 ]; then
		command -v fakeroot >/dev/null || die "apk mkpkg records file owners: run as root or install fakeroot"
		as_root=(fakeroot --)
	fi
	echo "Using $apk_tool ($apk_version)${as_root:+ under fakeroot}"
fi

pkgver=$version-r$release
mkdir -p "$out"
out=$(cd "$out" && pwd)

work=$(mktemp -d "${TMPDIR:-/tmp}/openwrtctl-pkg.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Append entries to an uncompressed tar the way ipkg-build writes them: GNU format, owner 0:0,
# fixed time. The mode is given here and not taken from the file system, so the result is the
# same on every machine (Windows has no execute bit).
# tar_add ARCHIVE DIR MODE MEMBER...
tar_add() {
	local archive=$1 dir=$2 mode=$3
	shift 3
	tar --append --file="$archive" --directory="$dir" --format=gnu --no-recursion \
		--numeric-owner --owner=0 --group=0 --mtime="@$epoch" --mode="$mode" -- "$@"
}

gzip_to() {
	gzip -n -c "$1" >"$2"
}

# The installed files, shared by both formats.
root=$work/root
mkdir -p "$root/usr/bin" "$root/etc/$name"
cp "$binary" "$root/usr/bin/$name"
cp "$config_file" "$root/etc/$name/config.toml"
chmod 0755 "$root" "$root/usr" "$root/usr/bin" "$root/etc" "$root/etc/$name" "$root/usr/bin/$name"
chmod 0644 "$root/etc/$name/config.toml"
conffile=/etc/$name/config.toml

# Scripts as include/package-pack.mk writes them for a package without its own scripts.
# opkg: postinst and prerm (24.10).
write_ipk_scripts() {
	cat >"$1/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF
	cat >"$1/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF
}

# apk: post-install, post-upgrade and pre-deinstall (25.12).
write_apk_scripts() {
	cat >"$1/post-install" <<EOF
#!/bin/sh
[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s \${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
add_group_and_user
default_postinst
EOF
	{
		echo '#!/bin/sh'
		echo 'export PKG_UPGRADE=1'
		sed '/^\s*#!/d' "$1/post-install"
	} >"$1/post-upgrade"
	cat >"$1/pre-deinstall" <<EOF
#!/bin/sh
[ -s \${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$name"
default_prerm
EOF
}

build_ipk() {
	local arch=$1
	local dir=$work/ipk-$arch
	local file=$out/${name}_${pkgver}_${arch}.ipk
	mkdir -p "$dir/control"

	# data.tar: what --sort=name gives for this tree in ipkg-build.
	tar_add "$dir/data.tar" "$root" 0755 ./ ./etc/ ./etc/$name/
	tar_add "$dir/data.tar" "$root" 0644 ./etc/$name/config.toml
	tar_add "$dir/data.tar" "$root" 0755 ./usr/ ./usr/bin/ ./usr/bin/$name
	gzip_to "$dir/data.tar" "$dir/data.tar.gz"
	# ipkg-build: Installed-Size is the size of the uncompressed data.tar.
	local installed_size
	installed_size=$(wc -c <"$dir/data.tar" | tr -d ' ')

	# Fields in the order of Package/<name>/CONTROL in include/package-pack.mk. The description
	# line starts with two spaces there too.
	cat >"$dir/control/control" <<EOF
Package: $name
Version: $pkgver
Depends: $(IFS=,; echo "${depends[*]}" | sed 's/,/, /g')
Source: $source_path
SourceName: $name
License: $license
Section: $section
SourceDateEpoch: $epoch
URL: $url
Maintainer: $maintainer
Architecture: $arch
Installed-Size: $installed_size
Description:  $description
EOF
	echo "$conffile" >"$dir/control/conffiles"
	write_ipk_scripts "$dir/control"

	tar_add "$dir/control.tar" "$dir/control" 0755 ./
	tar_add "$dir/control.tar" "$dir/control" 0644 ./conffiles ./control
	tar_add "$dir/control.tar" "$dir/control" 0755 ./postinst ./prerm
	gzip_to "$dir/control.tar" "$dir/control.tar.gz"

	echo 2.0 >"$dir/debian-binary"
	# The outer archive is a gzip'd tar (not ar), members in this order.
	tar_add "$dir/package.tar" "$dir" 0644 ./debian-binary ./data.tar.gz ./control.tar.gz
	gzip_to "$dir/package.tar" "$file"

	local members
	members=$(tar -tzf "$file" | tr '\n' ' ')
	[ "$members" = "./debian-binary ./data.tar.gz ./control.tar.gz " ] ||
		die "unexpected members in $file: $members"
	echo "Built $file ($(wc -c <"$file" | tr -d ' ') bytes)"
}

build_apk() {
	local arch=$1
	local dir=$work/apk-$arch
	local file=$out/$name-${pkgver}_${arch}.apk
	local files=$dir/files
	local meta=$files/lib/apk/packages
	mkdir -p "$dir/scripts"
	cp -R "$root" "$files"
	mkdir -p "$meta"
	# apk mkpkg takes modes from the file system.
	find "$files" -type d -exec chmod 0755 {} +
	chmod 0644 "$files$conffile"
	chmod 0755 "$files/usr/bin/$name"

	# Files OpenWrt adds under /lib/apk/packages: the file list (taken before the other two
	# exist, sorted), the conffiles and their SHA-256 sums, which sysupgrade uses to back up
	# changed conffiles.
	(cd "$files" && find . \( -type f -o -type l \) | sed 's|^\.||' | LC_ALL=C sort) >"$dir/list"
	mv "$dir/list" "$meta/$name.list"
	echo "$conffile" >"$meta/$name.conffiles"
	echo "$conffile $(sha256sum "$files$conffile" | cut -d' ' -f1)" >"$meta/$name.conffiles_static"
	chmod 0644 "$meta/$name.list" "$meta/$name.conffiles" "$meta/$name.conffiles_static"
	# cp gave the files the time of now; apk mkpkg should replace it, but do not rely on that.
	find "$files" -exec touch -h -d "@$epoch" {} +

	write_apk_scripts "$dir/scripts"

	"${as_root[@]}" "$apk_tool" mkpkg \
		--info "name:$name" \
		--info "version:$pkgver" \
		--info "description:$description" \
		--info "arch:$arch" \
		--info "license:$license" \
		--info "origin:$source_path" \
		--info "url:$url" \
		--info "maintainer:$maintainer" \
		--info "depends:${depends[*]}" \
		--script "post-install:$dir/scripts/post-install" \
		--script "post-upgrade:$dir/scripts/post-upgrade" \
		--script "pre-deinstall:$dir/scripts/pre-deinstall" \
		--files "$files" \
		--output "$file"

	# Read it back, so that a broken package fails here and not on a router.
	local dump field
	dump=$("$apk_tool" adbdump "$file") || die "apk adbdump cannot read $file"
	for field in "name: $name" "version: $pkgver" "arch: $arch" "$name.conffiles_static" ucode-mod-ubus; do
		grep -qF -- "$field" <<<"$dump" || {
			echo "$dump" >&2
			die "no '$field' in the metadata of $file (dump above)"
		}
	done
	echo "Built $file ($(wc -c <"$file" | tr -d ' ') bytes)"
}

for arch in "${arches[@]}"; do
	case $format in
	ipk) build_ipk "$arch" ;;
	apk) build_apk "$arch" ;;
	both) build_ipk "$arch"; build_apk "$arch" ;;
	esac
done
