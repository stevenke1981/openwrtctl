#!/bin/sh
# Install, upgrade and remove the openwrtctl package inside an OpenWrt root file system, e.g.
#
#   docker run --rm -v "$PWD:/w" -w /w openwrt/rootfs:x86-64-24.10.8 \
#     sh packaging/openwrt/test-install.sh out/openwrtctl_0.1.0-r1_x86_64.ipk out/openwrtctl_0.1.0-r2_x86_64.ipk
#   docker run --rm -v "$PWD:/w" -w /w openwrt/rootfs:x86-64-25.12.6 \
#     sh packaging/openwrt/test-install.sh out/openwrtctl-0.1.0-r1_x86_64.apk out/openwrtctl-0.1.0-r2_x86_64.apk
#
# OLD and NEW are the same build packaged with two release numbers (NEW higher). The package
# manager of the root file system decides the format: opkg (.ipk, 24.10) or apk (.apk, 25.12).
#
# A check that cannot run in the container (sysupgrade -l) is reported as SKIPPED and makes the
# script fail, unless OPENWRTCTL_ALLOW_SKIP=1: then the last line is "PASSED (skipped: ...)".
#
# It installs and removes packages: it runs only in a container (/.dockerenv), unless
# OPENWRTCTL_TEST_HERE=1. BusyBox ash: POSIX sh only. Exits non-zero at the first failed check.
set -eu

name=openwrtctl
bin=/usr/bin/$name
conf=/etc/$name/config.toml
marker="# changed by test-install.sh"

step() { echo "==> $*"; }
ok() { echo "    ok: $*"; }
skipped=''
skip() {
	echo "    SKIPPED: $*"
	skipped="${skipped:+$skipped; }$*"
}
fail() {
	echo "FAILED: $*" >&2
	exit 1
}

[ $# -eq 2 ] || fail "usage: test-install.sh OLD_PACKAGE NEW_PACKAGE"
[ -f /.dockerenv ] || [ "${OPENWRTCTL_TEST_HERE:-0}" = 1 ] ||
	fail "not in a container; set OPENWRTCTL_TEST_HERE=1 to run it here anyway"
old=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
new=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
[ -f "$old" ] || fail "not found: $1"
[ -f "$new" ] || fail "not found: $2"

if command -v apk >/dev/null 2>&1; then
	pm=apk
	# Only the given files: no repository index, no network.
	apk_add() { apk add --allow-untrusted --no-network --repositories-file /dev/null "$1"; }
elif command -v opkg >/dev/null 2>&1; then
	pm=opkg
	mkdir -p /var/lock # for opkg's lock file; the container has none (openwrt/docker README)
else
	fail "neither apk nor opkg found: is this an OpenWrt root file system?"
fi

case "$pm:$old:$new" in
apk:*.apk:*.apk | opkg:*.ipk:*.ipk) ;;
*) fail "wrong package format for $pm (apk: .apk, opkg: .ipk): $old $new" ;;
esac

. /etc/openwrt_release
echo "OpenWrt $DISTRIB_RELEASE ($DISTRIB_ARCH), package manager: $pm"

installed_version() {
	if [ $pm = apk ]; then
		apk list --installed --manifest "$name" 2>/dev/null | awk -v n="$name" '$1 == n { print $2 }'
	else
		opkg list-installed "$name" 2>/dev/null | awk -v n="$name" '$1 == n { print $3 }'
	fi
}

install_pkg() {
	if [ $pm = apk ]; then apk_add "$1"; else opkg install "$1"; fi
}

check_installed() {
	version=$(installed_version)
	[ -n "$version" ] || fail "$pm does not list $name as installed"
	ok "$pm lists $name $version"
	[ -x $bin ] || fail "$bin is missing or not executable"
	out=$($bin --version) || fail "$bin --version failed"
	ok "$bin --version: $out"
	[ -f $conf ] || fail "$conf is missing"
	grep -q '^transport = "local"' $conf || fail "$conf does not set transport = \"local\""
	ok "$conf exists"
	if [ $pm = apk ]; then
		grep -qx "$conf" /lib/apk/packages/$name.conffiles || fail "$conf not in /lib/apk/packages/$name.conffiles"
		grep -q "^$conf " /lib/apk/packages/$name.conffiles_static ||
			fail "$conf not in /lib/apk/packages/$name.conffiles_static"
		ok "$conf is a conffile (/lib/apk/packages/$name.conffiles*)"
	else
		awk -v n="$name" '/^Package:/ { p = $2 } p == n && /^ \// { print $1 }' /usr/lib/opkg/status |
			grep -qx "$conf" || fail "$conf is not a conffile in /usr/lib/opkg/status"
		ok "$conf is a conffile (/usr/lib/opkg/status)"
	fi
}

[ -z "$(installed_version)" ] || fail "$name is already installed"

step "install $(basename "$old")"
install_pkg "$old"
check_installed
old_version=$version

step "openwrtctl config path"
# Only the system-wide file may count here: no variable, an empty home folder.
home=$(mktemp -d)
path=$(
	unset OPENWRTCTL_CONFIG XDG_CONFIG_HOME
	HOME=$home $bin config path 2>&1
) || path="(failed) $path"
rmdir "$home"
case $path in
*"$conf"*) ok "config path: $path" ;;
*) fail "config path does not show $conf: $path" ;;
esac

step "change $conf, then upgrade to $(basename "$new")"
echo "$marker" >>$conf
install_pkg "$new"
check_installed
[ "$version" != "$old_version" ] || fail "version is still $old_version after the upgrade"
grep -qxF "$marker" $conf || fail "the upgrade replaced the changed $conf"
ok "the changed $conf was kept"
for f in $conf-opkg $conf.apk-new; do
	[ ! -e "$f" ] || echo "    note: the new default is in $f"
done

step "sysupgrade -l (files a sysupgrade backup keeps)"
if list=$(sysupgrade -l 2>/dev/null); then
	echo "$list" | grep -qx "$conf" || fail "sysupgrade -l does not list the changed $conf"
	ok "sysupgrade -l lists $conf"
else
	skip "sysupgrade -l does not run in this container"
fi

step "remove $name"
if [ $pm = apk ]; then apk del "$name"; else opkg remove "$name"; fi
[ -z "$(installed_version)" ] || fail "$pm still lists $name"
[ ! -e $bin ] || fail "$bin is still there"
ok "$bin is gone"
if [ -e $conf ]; then
	echo "    note: the changed $conf stays, as $pm keeps changed configuration files"
fi

if [ -n "$skipped" ]; then
	[ "${OPENWRTCTL_ALLOW_SKIP:-0}" = 1 ] ||
		fail "checks skipped: $skipped (OPENWRTCTL_ALLOW_SKIP=1 accepts that)"
	echo "PASSED (skipped: $skipped): $name on OpenWrt $DISTRIB_RELEASE with $pm"
else
	echo "PASSED: $name on OpenWrt $DISTRIB_RELEASE with $pm"
fi
