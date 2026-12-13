#!/usr/bin/env bash
# Build apk-tools v3 from source, the version OpenWrt 25.12 builds its packages with, and print
# the path of its `apk` binary (nothing else goes to standard output):
#
#   APK=$(packaging/openwrt/get-apk-tools.sh [DIR])
#
# DIR keeps the source and the build (default: ~/.cache/openwrtctl/apk-tools-VERSION); a second
# run reuses it. Linux only, written for Ubuntu. Missing build tools are installed with apt-get,
# through sudo unless root; fakeroot is installed too, because build-packages.sh needs it.
set -euo pipefail

# openwrt-25.12: package/system/apk/Makefile, PKG_VERSION and PKG_SOURCE_VERSION.
version=3.0.5
commit=b5a31c0d865342ad80be10d68f1bb3d3ad9b0866
repo=https://gitlab.alpinelinux.org/alpine/apk-tools.git
min_meson=0.64

dir=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/openwrtctl/apk-tools-$version}
apk=$dir/build/src/apk

log() { echo "get-apk-tools.sh: $*" >&2; }
die() {
	log "$*"
	exit 1
}

if [ -x "$apk" ] && "$apk" --version 2>/dev/null | grep -q "^apk-tools $version,"; then
	log "using $apk built before"
	echo "$apk"
	exit 0
fi

meson_ok() {
	local v
	v=$(meson --version 2>/dev/null) || return 1
	[ "$(printf '%s\n%s\n' "$min_meson" "$v" | sort -V | head -n 1)" = "$min_meson" ]
}

missing=()
command -v git >/dev/null || missing+=(git)
command -v cc >/dev/null || missing+=(gcc)
command -v pkg-config >/dev/null || missing+=(pkg-config)
command -v ninja >/dev/null || missing+=(ninja-build)
command -v fakeroot >/dev/null || missing+=(fakeroot)
meson_ok || missing+=(meson)
if command -v pkg-config >/dev/null; then
	pkg-config --exists openssl || missing+=(libssl-dev)
	pkg-config --exists zlib || missing+=(zlib1g-dev)
else
	missing+=(libssl-dev zlib1g-dev)
fi
if [ ${#missing[@]} -gt 0 ]; then
	command -v apt-get >/dev/null || die "install these (Debian names): ${missing[*]}"
	sudo=()
	[ "$(id -u)" = 0 ] || sudo=(sudo)
	log "installing ${missing[*]}"
	"${sudo[@]}" apt-get update -qq >&2
	# env, because sudo does not pass the caller's environment on.
	"${sudo[@]}" env DEBIAN_FRONTEND=noninteractive \
		apt-get install -y -qq --no-install-recommends "${missing[@]}" >&2
fi
meson=(meson)
if ! meson_ok; then
	# Older Ubuntu releases ship an older meson: take one from PyPI, in DIR.
	log "meson >= $min_meson needed, installing it from PyPI into $dir/venv"
	python3 -m venv "$dir/venv" >&2
	"$dir/venv/bin/pip" install --quiet 'meson>=1.3,<2' >&2
	meson=("$dir/venv/bin/meson")
fi

rm -rf "$dir/src" "$dir/build"
mkdir -p "$dir"
log "fetching apk-tools v$version"
git clone --quiet --depth 1 --branch "v$version" "$repo" "$dir/src" >&2
got=$(git -C "$dir/src" rev-parse HEAD)
[ "$got" = "$commit" ] || die "tag v$version is commit $got, expected $commit"

# The options of OpenWrt's host build (MESON_HOST_ARGS), without the help text (needs lua).
log "building apk-tools v$version"
VERSION=$version "${meson[@]}" setup "$dir/build" "$dir/src" \
	-Ddocs=disabled \
	-Dhelp=disabled \
	-Dlua=disabled \
	-Ddefault_library=static \
	-Durl_backend=wget \
	-Dzstd=disabled \
	-Dpython=disabled \
	-Dtests=disabled \
	-Dcrypto_backend=openssl >&2
ninja -C "$dir/build" src/apk >&2

"$apk" --version | grep -q "^apk-tools $version," || die "$apk does not report version $version"
log "built $("$apk" --version)"
echo "$apk"
