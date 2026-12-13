#!/usr/bin/env bash
# Checks of build-packages.sh with small made-up ELF files: which binaries and architectures it
# accepts and which it refuses. Builds .ipk only, so it runs on Linux and in Git Bash.
#
#   packaging/openwrt/tests/test-build-packages.sh
#
# BUILD_PACKAGES=path/to/build-packages.sh tests another copy of the script.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
script=${BUILD_PACKAGES:-$here/../build-packages.sh}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/openwrtctl-pkgtest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
export SOURCE_DATE_EPOCH=1765000000

# num VALUE SIZE DATA: the bytes of VALUE as printf escapes (DATA 1: little, 2: big endian).
num() {
	local v=$1 n=$2 data=$3 i
	local -a b=()
	for ((i = 0; i < n; i++)); do b+=($(((v >> (8 * i)) & 255))); done
	if [ "$data" = 2 ]; then
		for ((i = n - 1; i >= 0; i--)); do printf '\\%03o' "${b[i]}"; done
	else
		for ((i = 0; i < n; i++)); do printf '\\%03o' "${b[i]}"; done
	fi
}

# mkelf FILE CLASS DATA MACHINE FLAGS PTYPE: ELF header and two program headers, PT_LOAD and
# PTYPE (1: another PT_LOAD, 3: PT_INTERP).
mkelf() {
	local file=$1 class=$2 d=$3 machine=$4 flags=$5 ptype=$6 h p
	h='\177ELF'$(num "$class" 1 1)$(num "$d" 1 1)'\001'$(num 0 9 1)
	h+=$(num 2 2 "$d")$(num "$machine" 2 "$d")$(num 1 4 "$d")
	if [ "$class" = 1 ]; then
		h+=$(num 0 4 "$d")$(num 52 4 "$d")$(num 0 4 "$d")$(num "$flags" 4 "$d")
		h+=$(num 52 2 "$d")$(num 32 2 "$d")$(num 2 2 "$d")$(num 0 6 "$d")
		p=$(num 1 4 "$d")$(num 0 28 1)$(num "$ptype" 4 "$d")$(num 0 28 1)
	else
		h+=$(num 0 8 "$d")$(num 64 8 "$d")$(num 0 8 "$d")$(num "$flags" 4 "$d")
		h+=$(num 64 2 "$d")$(num 56 2 "$d")$(num 2 2 "$d")$(num 0 6 "$d")
		p=$(num 1 4 "$d")$(num 0 52 1)$(num "$ptype" 4 "$d")$(num 0 52 1)
	fi
	printf "$h$p" >"$file"
}

failures=0
# expect ok|fail "MESSAGE PART" ARGS...: run build-packages.sh with ARGS.
expect() {
	local want=$1 part=$2 status=0 out args
	shift 2
	args=${*//$tmp\/elf\//}
	out=$("$script" --version 0.1.0 --release 1 --format ipk --out "$tmp/out" "$@" 2>&1) || status=$?
	if [ "$want" = ok ] && [ $status = 0 ]; then
		echo "pass: accepted $args"
	elif [ "$want" = fail ] && [ $status != 0 ] && grep -qF -- "$part" <<<"$out"; then
		echo "pass: refused ($part) $args"
	else
		echo "FAIL: expected $want${part:+ ($part)}, got exit $status for $args"
		sed 's/^/      /' <<<"$out"
		failures=$((failures + 1))
	fi
}

e=$tmp/elf
mkdir -p "$e"
mkelf "$e/x86_64" 2 1 62 0 1
mkelf "$e/x86_64-dyn" 2 1 62 0 3
mkelf "$e/aarch64" 2 1 183 0 1
mkelf "$e/i386" 1 1 3 0 1
mkelf "$e/arm-hf" 1 1 40 $((0x05000400)) 1
mkelf "$e/arm-soft" 1 1 40 $((0x05000200)) 1
mkelf "$e/arm-hf-dyn" 1 1 40 $((0x05000400)) 3
mkelf "$e/mips-r2" 1 2 8 $((0x70001005)) 1
mkelf "$e/mipsel-r2" 1 1 8 $((0x70001005)) 1
mkelf "$e/mips-r6" 1 2 8 $((0x90001005)) 1
mkelf "$e/mips64" 2 2 8 $((0x80000007)) 1
head -c 30 "$e/x86_64" >"$e/short"
printf 'not a program\n' >"$e/text"

x=x86_64-unknown-linux-musl
expect ok '' --binary "$e/x86_64" --target $x --arch x86_64
expect fail 'dynamically linked' --binary "$e/x86_64-dyn" --target $x --arch x86_64
expect fail 'e_machine 62' --binary "$e/x86_64" --target aarch64-unknown-linux-musl --arch aarch64_generic
expect fail 'not on the line' --binary "$e/x86_64" --target $x --arch aarch64_generic
expect fail 'is not in' --binary "$e/x86_64" --target riscv64gc-unknown-linux-musl --arch x86_64
expect fail 'RUST_TARGET' --binary "$e/x86_64" --arch x86_64
expect fail 'not an ELF file' --binary "$e/text" --target $x --arch x86_64
expect fail 'ends early' --binary "$e/short" --target $x --arch x86_64
expect ok '' --binary "$e/aarch64" --target aarch64-unknown-linux-musl --arch aarch64_cortex-a53 --arch aarch64_generic
expect ok '' --binary "$e/i386" --target i586-unknown-linux-musl --arch i386_pentium-mmx
expect fail 'ELF class 1' --binary "$e/i386" --target $x --arch x86_64
expect ok '' --binary "$e/arm-hf" --target armv7-unknown-linux-musleabihf --arch arm_cortex-a7_neon-vfpv4
expect fail 'soft-float ARM binary' --binary "$e/arm-soft" --target armv7-unknown-linux-musleabihf --arch arm_cortex-a7_neon-vfpv4
expect fail 'hard-float ARM binary' --binary "$e/arm-hf" --target armv7-unknown-linux-musleabi --arch arm_cortex-a9
expect ok '' --binary "$e/arm-soft" --target armv7-unknown-linux-musleabi --arch arm_cortex-a9
expect ok '' --binary "$e/arm-soft" --target armv5te-unknown-linux-musleabi --arch arm_xscale
expect fail 'dynamically linked' --binary "$e/arm-hf-dyn" --target armv7-unknown-linux-musleabihf --arch arm_cortex-a9_neon
expect ok '' --binary "$e/mips-r2" --target mips-unknown-linux-musl --arch mips_24kc
expect fail 'byte order 2' --binary "$e/mips-r2" --target mipsel-unknown-linux-musl --arch mipsel_24kc
expect ok '' --binary "$e/mipsel-r2" --target mipsel-unknown-linux-musl --arch mipsel_74kc
expect fail 'MIPS ISA 9' --binary "$e/mips-r6" --target mips-unknown-linux-musl --arch mips_24kc
expect fail 'ELF class 2' --binary "$e/mips64" --target mips-unknown-linux-musl --arch mips_24kc

# The control file of an accepted package names the dependencies.
control=$(tar -xzOf "$tmp/out/openwrtctl_0.1.0-r1_x86_64.ipk" ./control.tar.gz | tar -xzOf - ./control)
if grep -qx 'Depends: ca-bundle, ucode, ucode-mod-fs, ucode-mod-ubus' <<<"$control"; then
	echo "pass: Depends in control"
else
	echo "FAIL: no Depends line in control:"
	sed 's/^/      /' <<<"$control"
	failures=$((failures + 1))
fi

if [ $failures -gt 0 ]; then
	echo "$failures check(s) failed"
	exit 1
fi
echo "all checks passed"
