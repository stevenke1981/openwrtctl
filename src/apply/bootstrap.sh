umask 077
d=/var/run/openwrtctl.in.$$
rm -rf "$d"
mkdir "$d" || exit 10
trap 'rm -rf "$d"' EXIT
trap 'exit 10' HUP INT TERM
cat > "$d/in"
[ "$(tail -n 1 "$d/in")" = "#END" ] || { echo "the transfer was cut off" >&2; exit 10; }
sed -n '/^#OPS$/q;p' "$d/in" > "$d/agent.sh"
sed '1,/^#OPS$/d;/^#END$/d' "$d/in" > "$d/ops"
rm -f "$d/in"
sh "$d/agent.sh" begin "$d" "$@"
