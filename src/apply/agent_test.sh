# Runs agent.sh for real in a temporary folder with stand-ins for the router's programs:
#   sh agent_test.sh FOLDER_WITH_SCRIPTS TEMPORARY_FOLDER SCENARIO
# `running/` is what the "services" read at their last reload, `etc/config` what a program sees and
# `flash` what would be left after a power cut.
src=$1
T=$2/$3
SH=${TEST_SHELL:-sh}
mkdir -p "$T/bin" "$T/etc/config" "$T/var/run" "$T/tmp" "$T/proc" "$T/under" "$T/running" "$T/procd"
: > "$T/proc/mounts"
: > "$T/log"
export T SH

stub() { { echo '#!/bin/sh'; cat; } > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
real_mv=$(command -v mv)
stub mv <<END
for last; do :; done
if grep -q " \$last " "\$T/proc/mounts"; then echo "mv: Device or resource busy" >&2; exit 1; fi
[ -e "\$T/mv_fails" ] && case \$last in *"/etc/config/\$(cat "\$T/mv_fails")") rm "\$T/mv_fails"; exit 1 ;; esac
exec $real_mv "\$@"
END
stub mount <<'END'
[ "$1" = --bind ] || exit 1
c=${3##*/}
[ "$(cat "$T/mount_fails" 2>/dev/null)" != "$c" ] || exit 1
/usr/bin/mv "$3" "$T/under/$c" 2>/dev/null || /bin/mv "$3" "$T/under/$c"
ln "$2" "$3"
echo "tmpfs $3 tmpfs rw 0 0" >> "$T/proc/mounts"
END
stub umount <<'END'
[ "$1" != -l ] || shift
grep -q " $1 " "$T/proc/mounts" || exit 1
rm -f "$1"
ln "$T/under/${1##*/}" "$1" && rm -f "$T/under/${1##*/}"
grep -v " $1 " "$T/proc/mounts" > "$T/proc/m"
cat "$T/proc/m" > "$T/proc/mounts"
END
stub flock <<'END'
[ "$1" = -n ] || exit 2
until mkdir "$T/holder.d" 2>/dev/null; do sleep 0.1; done
held=$(cat "$T/holder" 2>/dev/null)
r=1
if [ -z "$held" ] || [ "$held" = "$PPID" ] || ! [ -e "/proc/$held/fd/9" ]; then
	echo "$PPID" > "$T/holder"
	r=0
fi
rmdir "$T/holder.d"
exit $r
END
stub uci <<'END'
[ "$1 $3 $5" = "-c -t batch" ] || exit 1
while read -r verb rest; do
	case $verb in
		bad) echo "uci: Invalid argument" >&2 ;;
		commit) ;;
		*) echo "${rest#*.}" >> "$2/${rest%%.*}" ;;
	esac
done
END
stub pgrep <<'END'
case $2 in
	*rc.common*)
		p=$(cat "$T/hanging" 2>/dev/null)
		[ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo "$p" ;;
	*) p=$(cat "$T/procd/${2##* }" 2>/dev/null)
		[ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo "$p" ;;
esac
END
stub ubus <<'END'
shift 3
echo "$1 $2 $3" >> "$T/log"
case "$1 $2" in
	"uci confirm") [ ! -e "$T/luci_waits" ] || exit 6; exit 5 ;;
	"service set")
		[ ! -e "$T/no_procd" ] || exit 1
		id=${3#*openwrtctl-}; id=${id%%\"*}
		: > "$T/procd/$id.on"
		( while [ -e "$T/procd/$id.on" ]; do
			"$SH" "$T/var/run/openwrtctl/agent.sh" watch "$id" &
			echo $! > "$T/procd/$id"
			wait $!
			sleep 1
		done ) < /dev/null > "$T/watch.out" 2>&1 & ;;
	"service delete")
		id=${3#*openwrtctl-}; id=${id%%\"*}
		rm -f "$T/procd/$id.on"
		kill "$(cat "$T/procd/$id" 2>/dev/null)" 2>/dev/null ;;
	"service event")
		c=${3##*:\"}; c=${c%%\"*}
		if [ -e "$T/hang" ]; then
			rm "$T/hang"
			sleep 1000 < /dev/null > /dev/null 2>&1 &
			echo $! > "$T/hanging"
		fi
		p=$(cat "$T/hanging" 2>/dev/null)
		# Procd runs one reload at a time.
		if [ -z "$p" ] || ! kill -0 "$p" 2>/dev/null; then cat "$T/etc/config/$c" > "$T/running/$c"; fi ;;
esac
exit 0
END
for p in logger reboot sync; do echo "echo $p \"\$@\" >> \"\$T/log\"" | stub $p; done
PATH=$T/bin:$PATH
export PATH

# A hanging reload is given up after 7 instead of 30 seconds.
sed -e "s|^R=\$|R=$T|" -e 's/-lt 30 /-lt 7 /' "$src/agent.sh" > "$T/agent.sh"
sed "s|/var/run/|$T/var/run/|" "$src/bootstrap.sh" > "$T/bootstrap.sh"
for c in network firewall; do
	echo "old $c" > "$T/etc/config/$c"
	cp "$T/etc/config/$c" "$T/running/$c"
done

fail() { echo "FAILED $3$scenario: $1"; cat "$T/log" "$T/watch.out" 2>/dev/null; kill_all; exit 1; }
kill_all() {
	for f in "$T"/procd/*; do case $f in *.on) rm -f "$f" ;; esac; done
	for f in "$T"/procd/* "$T/hanging"; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done
}
is() { [ "$1" = "$2" ] || fail "expected '$2', found '$1' ($3)"; }
# ID SECONDS OPS CONFIG..
begin() {
	id=$1 secs=$2 ops=$3
	shift 3
	{ cat "$T/agent.sh"; echo "#OPS"; echo "$ops"; echo "#END"; } | "$SH" "$T/bootstrap.sh" "$id" "$secs" "$@" 2>> "$T/err"
}
agent() { "$SH" "$T/var/run/openwrtctl/agent.sh" "$@"; }
st() { s=$(agent status "$1"); echo "${s%% *}"; }
wait_for() {
	i=0
	while [ "$(st "$1")" != "$2" ]; do
		i=$((i + 1))
		[ "$i" -lt "${3:-30}" ] || fail "still $(agent status "$1") instead of $2"
		sleep 1
	done
}
flash() { if [ -e "$T/under/$1" ]; then tail -n 1 "$T/under/$1"; else tail -n 1 "$T/etc/config/$1"; fi; }
see() { tail -n 1 "$T/etc/config/$1"; }
run() { tail -n 1 "$T/running/$1"; }
no_rest() {
	is "$(cat "$T/proc/mounts")" "" mounts
	is "$(ls -A "$T/etc/config" | tr '\n' ' ')" "firewall network " "files on flash"
	is "$(ls -A "$T/under")" "" under
	! [ -e "$T/var/run/openwrtctl/new" ] && ! [ -e "$T/var/run/openwrtctl/old" ] || fail "copies left"
	is "$(ls -A "$T/var/run" | grep -v -e '^openwrtctl$' -e '^openwrtctl.lock$')" "" "/var/run"
}
old_again() {
	for c in network firewall; do
		is "$(see $c)" "old $c" visible
		is "$(run $c)" "old $c" running
	done
	no_rest
}
NEW="set network.lan.x='1'
set firewall.a.b='2'
commit network
commit firewall"

scenario=$3
case $scenario in
	confirm)
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 ready
		is "$(see network)" "lan.x='1'" visible
		is "$(run firewall)" "a.b='2'" running
		is "$(flash network)$(flash firewall)" "old networkold firewall" "flash before the confirmation"
		is "$(agent confirm a2)" none "confirmation with a wrong id"
		is "$(st a1)" ready state
		s=$(agent confirm a1)
		is "${s%% *}" committed confirm
		is "$(flash network)$(flash firewall)" "lan.x='1'a.b='2'" "flash after the confirmation"
		no_rest
		agent finish a1
		[ ! -e "$T/var/run/openwrtctl" ] || fail "session left"
		is "$(grep -c '"network"' "$T/log")" 1 "reloads of network"
		;;
	nobody)
		# With network, `ready` comes 10 seconds after the start at the earliest. It must last long
		# enough to be seen by a slow machine that runs every scenario at once.
		begin a1 30 "$NEW" network firewall || fail begin
		wait_for a1 ready
		wait_for a1 rolled_back 45
		old_again
		is "$(agent confirm a1 | cut -d' ' -f1)" rolled_back "late confirmation"
		old_again
		;;
	early)
		# A confirmation before the reload is over proves nothing.
		begin a1 12 "$NEW" network firewall || fail begin
		wait_for a1 active
		is "$(agent confirm a1 | cut -d' ' -f1)" active "early confirmation"
		wait_for a1 rolled_back
		old_again
		;;
	killed)
		begin a1 16 "$NEW" network firewall || fail begin
		wait_for a1 active
		kill -9 "$(cat "$T/procd/a1")"
		sleep 3
		is "$(see network)" "lan.x='1'" "visible after the kill"
		wait_for a1 rolled_back
		old_again
		;;
	stopped)
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 active
		ubus -t 5 call service delete '{"name":"openwrtctl-a1"}'
		wait_for a1 rolled_back 8
		old_again
		;;
	reboot)
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 ready
		rm -f "$T/procd/a1.on"
		kill -9 "$(cat "$T/procd/a1")"
		is "$(flash network)$(flash firewall)" "old networkold firewall" "flash at the power cut"
		;;
	half_committed)
		# Killed between the two files: the next start completes it.
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 ready
		S=$T/var/run/openwrtctl
		rm -f "$T/procd/a1.on"
		kill -9 "$(cat "$T/procd/a1")"
		for c in network firewall; do cp "$S/new/$c" "$T/etc/config/.$c.openwrtctl"; done
		umount -l "$T/etc/config/network"
		mv -f "$T/etc/config/.network.openwrtctl" "$T/etc/config/network"
		echo "committing " > "$S/state"
		"$SH" "$S/agent.sh" watch a1
		is "$(st a1)" committed state
		is "$(flash network)$(flash firewall)" "lan.x='1'a.b='2'" flash
		no_rest
		;;
	half_mounted)
		echo firewall > "$T/mount_fails"
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 rolled_back
		old_again
		;;
	flash_fails)
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 ready
		echo firewall > "$T/mv_fails"
		agent confirm a1 > /dev/null
		;;
	two)
		begin a1 30 "$NEW" network firewall || fail begin
		begin b2 30 "$NEW" network firewall
		is "$?" 11 "second run"
		wait_for a1 ready
		begin b2 30 "set firewall.z.z='9'" firewall
		is "$?" 11 "second run while the first waits"
		is "$(agent confirm a1 | cut -d' ' -f1)" committed confirm
		begin b2 30 "set firewall.z.z='9'" firewall || fail "run after the first"
		is "$(st a1)" none "first session"
		wait_for b2 ready
		is "$(agent confirm b2 | cut -d' ' -f1)" committed "second confirm"
		is "$(flash network)$(flash firewall)" "lan.x='1'z.z='9'" flash
		no_rest
		;;
	same_moment)
		( begin a1 30 "$NEW" network firewall; echo $? > "$T/r1" ) &
		p1=$!
		( begin b2 30 "$NEW" network firewall; echo $? > "$T/r2" ) &
		wait $p1 $!
		is "$(sort "$T/r1" "$T/r2" | tr '\n' ' ')" "0 11 " "results"
		w=$(cat "$T/var/run/openwrtctl/id")
		wait_for "$w" ready
		is "$(agent confirm "$w" | cut -d' ' -f1)" committed confirm
		is "$(grep -c "lan.x" "$T/etc/config/network")" 1 "applied once"
		no_rest
		;;
	abandoned)
		# The watchdog is gone for good and nobody restarts it: the next run restores first.
		begin a1 30 "$NEW" network firewall || fail begin
		wait_for a1 active
		rm -f "$T/procd/a1.on"
		kill -9 "$(cat "$T/procd/a1")"
		echo 1 > "$T/var/run/openwrtctl/deadline"
		up=$(cut -d. -f1 /proc/uptime)
		[ "$up" -gt 130 ] || exit 0
		begin b2 60 "set firewall.z.z='9'" firewall || fail "second run"
		is "$(see network)$(run network)" "old networkold network" "network restored"
		wait_for b2 ready
		is "$(agent confirm b2 | cut -d' ' -f1)" committed confirm
		no_rest
		;;
	hanging)
		: > "$T/hang"
		begin a1 14 "$NEW" network firewall || fail begin
		wait_for a1 rolling_back
		wait_for a1 rolled_back 90
		old_again
		! grep -q reboot "$T/log" || fail "restarted without need"
		;;
	cancel)
		begin a1 60 "$NEW" network firewall || fail begin
		wait_for a1 active
		agent cancel a1 > /dev/null
		wait_for a1 rolled_back 12
		old_again
		;;
	exhausted)
		# Procd stopped restarting the watchdog: cancelling after the end restores at once.
		begin a1 30 "$NEW" network firewall || fail begin
		wait_for a1 active
		rm -f "$T/procd/a1.on"
		kill -9 "$(cat "$T/procd/a1")"
		agent cancel a1 > /dev/null
		is "$(st a1)" active "too early to take over"
		echo 1 > "$T/var/run/openwrtctl/deadline"
		up=$(cut -d. -f1 /proc/uptime)
		[ "$up" -gt 20 ] || exit 0
		is "$(agent cancel a1 | cut -d' ' -f1)" rolled_back "cancelled after the end"
		old_again
		;;
	refused)
		S=$T/var/run/openwrtctl
		mkdir -p "$T/tmp/.uci" "$T/var/run/rpcd/uci-x"
		echo staged > "$T/tmp/.uci/network"
		begin a1 30 "$NEW" network firewall; is "$?" 12 "staged by uci"
		rm "$T/tmp/.uci/network"
		echo staged > "$T/var/run/rpcd/uci-x/firewall"
		begin a1 30 "$NEW" network firewall; is "$?" 12 "staged in LuCI"
		rm -r "$T/var/run/rpcd"
		: > "$T/luci_waits"
		begin a1 30 "$NEW" network; is "$?" 11 "LuCI waits for a confirmation"
		rm "$T/luci_waits"
		begin a1 30 "bad x" network; is "$?" 15 "refused by uci"
		begin a1 30 "$NEW" network missing; is "$?" 14 "no such file"
		: > "$T/no_procd"
		begin a1 30 "$NEW" network; is "$?" 17 "no watchdog"
		rm "$T/no_procd"
		{ cat "$T/agent.sh"; echo "#OPS"; echo "set network.lan.x="; } | "$SH" "$T/bootstrap.sh" a1 30 network 2>/dev/null
		is "$?" 10 "cut off"
		[ ! -e "$S" ] && [ ! -e "$S.new" ] || fail "session left"
		old_again
		;;
	meanwhile)
		# Somebody else saves between our copy and the activation.
		begin a1 30 "$NEW" network firewall || fail begin
		echo "theirs" >> "$T/etc/config/network"
		wait_for a1 rolled_back
		is "$(see network)" theirs "their change"
		no_rest
		;;
	*setup) echo "ok $scenario"; exit 0 ;;
	*) fail "unknown scenario" ;;
esac
if [ "$scenario" = flash_fails ]; then
	wait_for a1 rolled_back
	old_again
fi
kill_all
echo "ok $scenario"
