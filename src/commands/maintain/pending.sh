# Runs on the router (BusyBox ash). Refuses while a settings change of openwrtctl is not finished
# (src/apply/agent.sh): its new files are mounted over /etc/config and are not on flash yet.
#   check              exit 3 and one line per reason when a change is not finished
#   locked PROGRAM...  runs PROGRAM only when none is, under the lock of the agent, so that no
#                      change can start while it runs
R=
S=$R/var/run/openwrtctl

settled() {
	busy=
	if ! [ -r "$R/proc/mounts" ]; then
		echo unreadable
		return 1
	fi
	while read -r dev point rest; do
		case $point in "$R/etc/config/"?*) echo "mounted ${point#"$R"}"; busy=1 ;; esac
	done < "$R/proc/mounts"
	if [ -e "$S/state" ]; then
		st=
		read -r st rest < "$S/state"
		case $st in
			committed | rolled_back) ;;
			*) echo "state ${st:-unknown}"; busy=1 ;;
		esac
	fi
	[ -z "$busy" ]
}

case $1 in
	check) settled || exit 3 ;;
	locked)
		shift
		umask 077
		exec 9> "$S.lock" || exit 4
		n=0
		until flock -n 9; do
			n=$((n + 1))
			[ "$n" -lt 10 ] || { echo locked; exit 3; }
			sleep 1
		done
		settled || exit 3
		# A program that leaves something running must not keep the lock.
		"$@" 9>&-
		;;
	*) exit 2 ;;
esac
