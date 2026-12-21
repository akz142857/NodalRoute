# One Authorization Services call, bounded to one pair of precomputed peers.
# No arguments from the user-writable inbox are ever read or executed.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
session=$1 iface=$2 pid=$3 dual=$4 original=$5 backup=$6 prior=$7 owner=$8 id=$9
base=/private/var/run/com.claycosmos.nodalroute.pf
box="$base.maintenance.$id"
locked() { /usr/bin/lockf -k -t 5 "$base.lock" /bin/sh -c "$session" nr "$@"; }
mkdir "$box"
cleanup() {
    rmdir "$box/in/primary" "$box/in/backup" "$box/in/hold" 2>/dev/null || :
    rmdir "$box/in" "$box/ready" "$box" 2>/dev/null || :
}
trap cleanup EXIT
mkdir "$box/in"
chown "$owner" "$box/in"
chmod 711 "$box"
if [ "$prior" = 1 ]; then
    generation=$(cat "$base/session")
    locked retarget "$iface" "$pid" "$dual" '' "$original" "$generation" >/dev/null
else
    locked arm "$iface" "$pid" "$dual" "$session" >/dev/null
    generation=$(cat "$base/session")
fi
mkdir "$box/ready"
# If the supervising user process also dies, leave PF closed. Never drop
# protection solely because a deadline expired or a machine resumed.
end=$(($(date +%s)+660))
while [ "$(date +%s)" -lt "$end" ]; do
    [ "$(cat "$base/session")" = "$generation" ] || exit 1
    if [ -d "$box/in/hold" ]; then exit 1
    elif [ -d "$box/in/primary" ]; then final=$original
    elif [ -d "$box/in/backup" ]; then final=$backup
    else sleep 1; continue
    fi
    # If recover_job restarted TUN during maintenance, the session generation
    # is unchanged while pid/tun moved forward. Follow the live pair and
    # rewrite the utun name in the expected/final rules to avoid locking the
    # user permanently in PF.
    cur_iface=$(cat "$base/tun")
    cur_pid=$(cat "$base/pid")
    cur_dual=$dual
    cur_final=$final
    if [ "$cur_iface" != "$iface" ]; then
        cur_dual=$(printf '%s\n' "$dual" | sed "s/ on $iface / on $cur_iface /g")
        cur_final=$(printf '%s\n' "$final" | sed "s/ on $iface / on $cur_iface /g")
    fi
    if [ "$prior" = 1 ]; then
        locked retarget "$cur_iface" "$cur_pid" "$cur_final" '' "$cur_dual" "$generation"
    else
        locked release "$cur_iface" "$cur_pid" '' '' "$cur_dual" "$generation"
    fi
    exit 0
done
exit 1
