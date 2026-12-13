# Runs on the router (BusyBox ash). New settings are active from RAM: a copy of each configuration
# file is mounted over the one on flash, which stays as it is until a new connection confirms.
# docs/safety.md explains the states.
R=
S=$R/var/run/openwrtctl
C=$R/etc/config
umask 077

say() { echo "$2" >&2; exit "$1"; }
now() { read -r up rest < /proc/uptime; echo "${up%%.*}"; }
get() { cat "$S/$1" 2>/dev/null; }
state() { st=; why=; read -r st why 2>/dev/null < "$S/state"; }
# Only for the own session: a watchdog that was given up must not write into the next one.
set_state() { [ "$(get id)" = "$id" ] && echo "$1 $2" > "$S/state.new" && mv -f "$S/state.new" "$S/state"; }
mounted() { grep -q " $C/$1 " "$R/proc/mounts"; }
reloading() { pgrep -f "rc.common .*$1 reload" 2>/dev/null; }
lock() {
	exec 9> "$S.lock" || return 1
	n=0
	until flock -n 9; do
		n=$((n + 1))
		[ "$n" -lt 10 ] || return 1
		sleep 1
	done
}
tell() {
	for c in $(get configs); do
		ubus -t 5 call service event \
			"{\"type\":\"config.change\",\"data\":{\"package\":\"$c\"}}" > /dev/null 2>&1 || return 1
	done
}
forget() { ubus -t 5 call service delete "{\"name\":\"openwrtctl-$1\"}" > /dev/null 2>&1; }

# Changes that somebody else staged but did not save.
pending() {
	for f in "$R/tmp/.uci/$1" "$R"/var/run/rpcd/uci-*/"$1"; do
		[ -s "$f" ] && return 0
	done
	return 1
}

unbind() {
	n=0
	while mounted "$1" && [ "$n" -lt 5 ]; do
		umount -l "$C/$1" 2>/dev/null || umount "$C/$1" 2>/dev/null
		n=$((n + 1))
	done
	mounted "$1" || return 0
	# The mounted file itself gets the old content, so that the services read it.
	[ -f "$S/old/$1" ] && cat "$S/old/$1" > "$S/new/$1"
	return 1
}

# Procd runs one reload after the other, so a hanging one also blocks the one that restores.
settle_undo() {
	[ -z "$quick" ] || return 0
	for round in 1 2; do
		n=0
		while [ "$n" -lt 30 ]; do
			sleep 1
			n=$((n + 1))
			[ "$n" -lt 4 ] || reloading > /dev/null || return 0
		done
		kill -9 $(reloading) 2>/dev/null
		tell
	done
	sleep 5
	for s in network firewall dropbear; do
		if reloading "/$s" > /dev/null; then
			logger -t openwrtctl "$s does not reload; restarting with the old settings"
			sync
			reboot
			return
		fi
	done
}

undo() {
	state
	was=$st
	set_state rolling_back "$1"
	for c in $(get configs); do
		unbind "$c"
		rm -f "$C/.$c.openwrtctl"
	done
	if [ "$was" != prepared ]; then
		tell || { sleep 2; tell; }
		settle_undo
	fi
	rm -rf "$S/old" "$S/new"
	set_state rolled_back "$1"
	logger -t openwrtctl "old settings restored: $1"
}

# Can be repeated after an interruption. The complete new files are on flash already.
finish_commit() {
	bad=
	for c in $(get configs); do
		unbind "$c"
		if [ -f "$C/.$c.openwrtctl" ]; then
			mv -f "$C/.$c.openwrtctl" "$C/$c" || bad=1
		fi
	done
	sync
	if [ -n "$bad" ]; then
		for c in $(get configs); do
			cmp -s "$S/old/$c" "$C/$c" && continue
			cp -p "$S/old/$c" "$C/.$c.openwrtctl" && mv -f "$C/.$c.openwrtctl" "$C/$c"
		done
		sync
		undo "the new settings could not be written to flash"
		return
	fi
	rm -rf "$S/old" "$S/new"
	set_state committed
}

commit() {
	for c in $(get configs); do
		t=$C/.$c.openwrtctl
		if ! cp -p "$S/new/$c" "$t" || ! cmp -s "$S/new/$c" "$t"; then
			undo "the new settings could not be written to flash"
			return
		fi
	done
	sync
	if set_state committing; then finish_commit; else undo "the router's memory is full"; fi
}

activate() {
	sleep 1
	lock || { undo "the lock is taken"; return 1; }
	if [ "$(now)" -ge "$(get start_by)" ]; then undo "the watchdog started too late"; return 1; fi
	for c in $(get configs); do
		if pending "$c" || ! cmp -s "$S/old/$c" "$C/$c"; then
			undo "somebody else changed $c at the same time"
			return 1
		fi
	done
	echo $(($(now) + $(get secs))) > "$S/deadline"
	if ! [ -s "$S/deadline" ] || ! set_state mounting; then
		undo "the router's memory is full"
		return 1
	fi
	for c in $(get configs); do
		if ! mount --bind "$S/new/$c" "$C/$c" || ! mounted "$c"; then
			umount -l "$C/$c" 2>/dev/null
			undo "the new $c could not be put in place"
			return 1
		fi
	done
	set_state active
	exec 9>&-
	tell || { undo "the services could not be told to reload"; return 1; }
}

# Whoever stops the watchdog gets the old settings back, not the unconfirmed ones.
stopped() {
	trap '' TERM INT HUP
	quick=1
	state
	case $st in
		committing) finish_commit ;;
		committed | rolled_back | '') ;;
		*) undo "the watchdog was stopped" ;;
	esac
	exit 0
}

# The only one who decides between the new and the old settings, so a late confirmation and the
# end of the waiting time cannot collide. Procd starts it again when it is killed.
watch() {
	id=$1
	if [ "$(get id)" != "$id" ]; then forget "$id"; exit 0; fi
	trap stopped TERM INT HUP
	state
	case $st in
		prepared) activate || { forget "$id"; exit 0; } ;;
		active | ready) ;;
		committing) finish_commit ;;
		committed | rolled_back) ;;
		*) undo "the watchdog was interrupted" ;;
	esac
	least=4
	case " $(get configs) " in *" network "* | *" wireless "*) least=10 ;; esac
	since=$(now)
	calm=0
	while state; [ "$st" = active ] || [ "$st" = ready ]; do
		if [ -e "$S/cancel" ]; then
			undo "it was cancelled"
		elif [ "$st" = ready ] && [ "$(get confirm)" = "$id" ]; then
			commit
		elif [ "$(now)" -ge "$(get deadline)" ]; then
			undo "nobody confirmed the new settings in time"
		else
			if [ "$st" = active ] && [ $(($(now) - since)) -ge "$least" ]; then
				if reloading > /dev/null; then calm=0; else calm=$((calm + 1)); fi
				[ "$calm" -lt 2 ] || set_state ready
			fi
			sleep 1
		fi
	done
	forget "$id"
	exit 0
}

watching() { pgrep -f "agent.sh watch $1" 2>/dev/null; }

# A session whose watchdog is gone for good. Stopping it with `forget` makes it restore.
rescue() {
	id=$(get id)
	forget "$id"
	n=0
	while pids=$(watching "$id"); do
		[ "$n" -lt 10 ] || kill -9 $pids 2>/dev/null
		[ "$n" -lt 12 ] || break
		n=$((n + 1))
		sleep 1
	done
	state
	case $st in
		committing) finish_commit ;;
		committed | rolled_back) ;;
		*) undo "the watchdog disappeared" ;;
	esac
}

recover() {
	rescue
	rm -rf "$S"
}

# Procd starts a watchdog at most 10 times an hour. When it no longer runs well after the end of
# the waiting time, whoever cancels restores the old settings.
cancel() {
	ask cancel "$1"
	end=$(get deadline)
	[ -n "$end" ] || end=$(get start_by)
	state
	case $st in
		committed | rolled_back | '') ;;
		*)
			if [ "$(get id)" = "$1" ] && [ "$(now)" -ge $((${end:-0} + 15)) ] &&
				! watching "$1" > /dev/null && sleep 2 && ! watching "$1" > /dev/null && lock; then
				rescue
			fi
			;;
	esac
	status "$1"
}

begin() {
	in=$1 new_id=$2 secs=$3
	shift 3
	lock || say 11 "another change is being prepared on the router"
	for d in "$S".in.*; do
		[ -d "$d" ] && ! [ -d "/proc/${d##*.}" ] && rm -rf "$d"
	done
	if [ -d "$S" ]; then
		state
		end=$(get deadline)
		[ -n "$end" ] || end=$(get start_by)
		case $st in
			committed | rolled_back) ;;
			*)
				left=$((${end:-0} + 120 - $(now)))
				[ "$left" -le 0 ] || say 11 "another change is not finished yet (${st:-unknown}); try again in up to $left seconds"
				;;
		esac
		recover
	fi
	id=$new_id
	ubus -t 5 call uci confirm '{"ubus_rpc_session":"openwrtctl"}' > /dev/null 2>&1
	[ $? -ne 6 ] || say 11 "a change made in LuCI still waits for its confirmation"
	N=$S.new
	rm -rf "$N"
	mkdir -p "$N/old" "$N/new" "$N/delta" || say 10 "cannot write to the router's memory"
	trap 'rm -rf "$N"' EXIT
	trap 'exit 10' HUP INT TERM
	size=0
	for c; do
		case $c in '' | *[!A-Za-z0-9_-]*) say 10 "invalid configuration name" ;; esac
		[ -f "$C/$c" ] || say 14 "there is no configuration $c"
		# The mount would land on another path than the one that is checked and removed.
		! [ -L "$C/$c" ] && ! [ -L "$C" ] || say 13 "/etc/config/$c is a symbolic link"
		! pending "$c" || say 12 "$c has changes that somebody staged but did not save; save them with 'uci commit $c', drop them with 'uci revert $c' or finish them in LuCI"
		! [ -e "$R/var/run/uci/$c" ] || say 13 "$c is overridden by /var/run/uci/$c"
		! mounted "$c" || say 13 "something is mounted over /etc/config/$c"
		rm -f "$C/.$c.openwrtctl"
		cp -p "$C/$c" "$N/old/$c" && cp -p "$C/$c" "$N/new/$c" || say 10 "cannot write to the router's memory"
	done
	uci -c "$N/new" -t "$N/delta" batch < "$in/ops" > /dev/null 2> "$N/err" || say 15 "uci failed: $(cat "$N/err")"
	! [ -s "$N/err" ] || say 15 "uci refused the change: $(cat "$N/err")"
	rm -rf "$N/delta" "$N/err"
	for c; do
		[ -s "$N/new/$c" ] || [ ! -s "$N/old/$c" ] || say 15 "$c would become empty"
		size=$((size + $(wc -c < "$N/new/$c")))
	done
	free=$(df -Pk "$C" 2>/dev/null | awk 'END { print $4 }')
	case $free in
		'' | *[!0-9]*) ;;
		*) [ "$free" -ge $((size / 1024 + 16)) ] || say 16 "only $free KiB are free on the flash" ;;
	esac
	cp "$in/agent.sh" "$N/agent.sh" && echo "$new_id" > "$N/id" && echo "$secs" > "$N/secs" &&
		echo "$*" > "$N/configs" && echo $(($(now) + 20)) > "$N/start_by" &&
		echo "prepared" > "$N/state" && [ -s "$N/state" ] && mv "$N" "$S" ||
		say 10 "cannot write to the router's memory"
	if ! ubus -t 10 call service set "{\"name\":\"openwrtctl-$id\",\"instances\":{\"apply\":{\"command\":[\"/bin/sh\",\"$S/agent.sh\",\"watch\",\"$id\"],\"respawn\":[\"3600\",\"1\",\"10\"]}}}" > /dev/null 2>&1; then
		# The watchdog takes the same lock before it changes anything.
		rm -rf "$S"
		forget "$id"
		say 17 "procd did not start the watchdog"
	fi
}

status() {
	if [ "$(get id)" = "$1" ]; then
		state
		end=$(get deadline)
		left=$((${end:-0} - $(now)))
		[ "$left" -gt 0 ] || left=0
		echo "$st $left $why"
	else
		echo none
	fi
}

# The files appear completely or not at all, so that the watchdog never reads half an id.
ask() {
	[ "$(get id)" = "$2" ] && echo "$2" > "$S/$1.new" && mv -f "$S/$1.new" "$S/$1"
}

confirm() {
	state
	if [ "$st" = ready ] && ask confirm "$1"; then
		n=0
		while [ "$n" -lt 20 ]; do
			state
			case $st in committed | rolled_back) break ;; esac
			sleep 1
			n=$((n + 1))
		done
	fi
	status "$1"
}

finish() {
	lock || exit 0
	state
	case $st in committed | rolled_back) ;; *) exit 0 ;; esac
	if [ "$(get id)" = "$1" ]; then forget "$1"; rm -rf "$S"; fi
}

quick=
cmd=$1
shift
case $cmd in
	begin | watch | status | confirm | finish | cancel) "$cmd" "$@" ;;
	*) exit 2 ;;
esac
