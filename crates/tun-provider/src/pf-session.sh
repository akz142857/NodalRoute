# Embedded in the signed executable. Never execute files from the user vault as root.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
anchor=com.apple/000.nodalroute
dir=/private/var/run/com.claycosmos.nodalroute.pf
pf=/sbin/pfctl
fail() { echo "NodalRoute PF: $*" >&2; exit 1; }
rules() { "$pf" -a "$anchor" -sr; }
enabled() {
    info=$("$pf" -si) || return 1
    printf '%s\n' "$info" | grep -q '^Status: Enabled'
}
layout() {
    root=$("$pf" -sr) || return 1
    # Darwin prints scrub directives in -sr as well. Accept the system's
    # Internet Sharing anchor only after the wildcard used by this session.
    printf '%s\n' "$root" | awk '
        !stage && ($0=="scrub-anchor \"com.apple/*\" all fragment reassemble" ||
                   $0=="scrub-anchor \"com.apple.internet-sharing\" all fragment reassemble") {next}
        !stage && ($0=="anchor \"com.apple/*\" all" || $0=="anchor \"com.apple/*\"") {stage=1; next}
        stage==1 && $0=="anchor \"com.apple.internet-sharing\" all" {stage=2; next}
        {bad=1}
        END {exit (bad || !stage)}
    ' || return 1
    list=$("$pf" -a com.apple -s Anchors) || return 1
    first=$(printf '%s\n' "$list" | awk 'NF{print $1;exit}')
    case "$first" in ""|000.nodalroute|com.apple/000.nodalroute) ;; *)
        [ "$(printf '%s\n' 000.nodalroute "${first##*/}" | sort | head -1)" = 000.nodalroute ] || return 1 ;;
    esac
    interfaces=$("$pf" -v -s Interfaces) || return 1
    if printf '%s\n' "$interfaces" | grep -i 'skip' | grep -v 'lo0' >/dev/null; then return 1; fi
}
live_tun() {
    running_job=$(/bin/launchctl print system/com.claycosmos.nodalroute.tun) || return 1
    actual=$(printf '%s\n' "$running_job" | awk '$1=="pid" && $2=="=" {print $3;exit}')
    [ "$actual" = "$2" ] && /sbin/ifconfig "$1" | grep -q 'inet 172\.19\.0\.1 '
}
# `pfctl -d` by any other tool invalidates every enable token. A reference
# which PF itself no longer lists has nothing left to release. Any unreadable
# or unknown answer keeps the record, so a held reference is never forgotten.
reference_gone() {
    refs=$("$pf" -s References 2>&1) || return 1
    printf '%s\n' "$refs" | awk -v token="$1" '
        $0=="TOKENS:" || $0=="No pf_enabled references" || $0=="No pf starter references held" {known=1}
        {for(i=1;i<=NF;i++) if($i"" == token"") held=1}
        END {exit !(known && !held)}'
}
release() {
    [ -d "$dir" ] || return 0
    current=$(rules) || return 1
    if [ -n "$current" ]; then
        [ -s "$dir/rules" ] && [ "$current" = "$(cat "$dir/rules")" ] || return 1
        "$pf" -a "$anchor" -F rules >/dev/null || return 1
        current=$(rules) || return 1
        [ -z "$current" ] || return 1
    fi
    if [ -s "$dir/token" ]; then
        token=$(cat "$dir/token") || return 1
        case "$token" in ""|*[!0-9]*) return 1;; esac
        "$pf" -X "$token" >/dev/null || reference_gone "$token" || return 1
    fi
    rm -f "$dir/session" "$dir/watcher" "$dir/started" "$dir/helper" "$dir/check" "$dir/pinned" "$dir/source" "$dir/live" "$dir/input" "$dir/normalized" "$dir/next"
    rm -f "$dir/token" "$dir/rules" "$dir/tun" "$dir/pid" "$dir/next-pid"
    rm -f "$dir/tailscale" "$dir/policy" "$dir/verified" "$dir/pulse" "$dir/paused" "$dir/drift" "$dir/blocked" "$dir/spawned" "$dir/evidence"
    rmdir "$dir"
}
job=system/com.claycosmos.nodalroute.tun
plist=/Library/LaunchDaemons/com.claycosmos.nodalroute.tun.plist
lock=/private/var/run/com.claycosmos.nodalroute.pf.lock
digest() { /usr/bin/openssl dgst -sha256 | awk '{print $NF}'; }
# Pin the already loaded launchd job. Never bootstrap a replacement, read
# commands from the profile, or restart after an explicit bootout.
fingerprint() {
    [ -f "$plist" ] && [ ! -L "$plist" ] && [ "$(stat -f %u "$plist")" = 0 ] || return 1
    first=$(/usr/bin/plutil -extract ProgramArguments.0 raw "$plist") || return 1
    if [ "$first" = /bin/sh ]; then offset=4; else offset=0; fi
    core=$(/usr/bin/plutil -extract ProgramArguments.$offset raw "$plist") || return 1
    config=$(/usr/bin/plutil -extract ProgramArguments.$((offset+3)) raw "$plist") || return 1
    for path in "$plist" "$core" "$config"; do
        [ -f "$path" ] && [ ! -L "$path" ] || return 1
        sum=$(digest < "$path") || return 1
        [ "${#sum}" = 64 ] || return 1
        printf '%s\n' "$sum"
    done
}
owned() {
    enabled && layout && [ -s "$dir/token" ] && [ -s "$dir/rules" ] || return 1
    states=$("$pf" -ss) || return 1
    [ -z "$states" ] || return 1
    current=$(rules) || return 1
    [ "$current" = "$(cat "$dir/rules")" ]
}
publish() {
    printf '%s\n' "$1" > "$dir/tun"
    printf '%s\n' "$2" > "$dir/next-pid"
    mv -f "$dir/next-pid" "$dir/pid"
    printf '%s %s %s\n' "$1" "$2" "$(digest < "$dir/source")" > "$dir/next"
    chmod 644 "$dir/next"
    mv -f "$dir/next" "$dir/live"
}
# Replace only this anchor in one PF transaction. Never flush between peers.
replace_rules() {
    owned || fail "PF ownership changed"
    live_tun "$1" "$2" || fail "TUN changed"
    apply_rules "$3"
    publish "$1" "$2"
}
apply_rules() {
    printf '%s\n' "$1" > "$dir/input"
    "$pf" -nv -a "$anchor" -f "$dir/input" > "$dir/normalized"
    grep -q 'nodalroute-lock' "$dir/normalized" || fail "invalid replacement"
    "$pf" -a "$anchor" -f "$dir/input"
    mv -f "$dir/normalized" "$dir/rules"
    mv -f "$dir/input" "$dir/source"
    owned || fail "PF verification failed"
}
start_watch() {
    [ -n "$1" ] || fail "missing embedded monitor"
    printf '%s\n' "$1" > "$dir/helper"
    uuidgen > "$dir/session"
    chmod 711 "$dir"
    (trap '' HUP; exec /bin/sh "$dir/helper" watch "$(cat "$dir/session")") </dev/null >/dev/null 2>&1 &
    echo "$!" > "$dir/watcher"
    for _ in $(jot 20); do [ -e "$dir/started" ] && return 0; sleep .1; done
    fail "recovery monitor unavailable"
}
watching() {
    [ -s "$dir/watcher" ] && kill -0 "$(cat "$dir/watcher")" 2>/dev/null
}
same_session() {
    [ -f "$dir/session" ] && read -r generation < "$dir/session" && [ "$generation" = "$1" ]
}
uplink() {
    /sbin/route -n get -inet default 2>/dev/null | awk '$1=="interface:" && $2~/^en[0-9]+$/ {print $2;exit}'
}
# Only the standalone, root-owned macOS network extension is supported.
# Never execute a CLI, read configuration or accept endpoint lists from the user.
ts_process() {
    /bin/ps -axww -o uid=,pid=,comm= | awk '
        NF==3 && $1=="0" && $2~/^[1-9][0-9]*$/ &&
        $3~/^\/Library\/SystemExtensions\/[A-Fa-f0-9-]+\/io\.tailscale\.ipn\.macsys\.network-extension\.systemextension\/Contents\/MacOS\/io\.tailscale\.ipn\.macsys\.network-extension$/ {
            found=$2 " " $3; n++
        } END {if(n==1) print found; else exit 1}'
}
ts_signed() {
    /usr/bin/codesign -v -R='anchor apple generic and identifier "io.tailscale.ipn.macsys.network-extension" and certificate leaf[subject.OU] = "W5364U7YZB"' "$1" 2>/dev/null
}
ts_sockets() {
    # -a intersects the PID and TCP selections. Only numeric kernel socket
    # endpoints, never names, command lines or arbitrary text, reach PF.
    /usr/sbin/lsof -nP -a -p "$1" -iTCP -Fpn 2>/dev/null
}
ts_transport() {
    awk -v pid="$1" -v dev="$2" '
        function endpoint(s, a, n) {
            n=split(s,a,":")
            if (a[n] !~ /^[1-9][0-9]*$/ || a[n]+0>65535) return 0
            port=a[n]
            sub(/:[0-9]+$/, "", s)
            if (s~/^\[[0-9a-fA-F:]+\]$/) {
                ip=substr(s,2,length(s)-2); family="inet6"
                return ip~/^[23][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]:/
            }
            if (split(s,a,/\./)!=4) return 0
            for (i=1;i<=4;i++) if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255) return 0
            ip=s; family="inet"
            return a[1]+0>0 && a[1]+0<224 && a[1]+0!=127
        }
        /^p/ {ours=($0=="p" pid);next}
        ours && /^n/ && split(substr($0,2),pair,"->")==2 {
            if (!endpoint(pair[1]) || port+0<1024) next
            src=ip; sport=port; af=family
            if (!endpoint(pair[2]) || family!=af || (port!=80 && port!=443)) next
            # Local control endpoints and FakeIP are not Internet relays. Do not
            # create implicit LAN, FakeIP or tailnet exceptions on the physical interface.
            if (af=="inet" && (ip~/^(10\.|192\.168\.|169\.254\.|198\.1[89]\.|172\.(1[6-9]|2[0-9]|3[01])\.)/ ||
                ip~/^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./)) next
            if (++count>64) exit
            print "pass out on " dev " " af " proto tcp from " src " port " sport " to " ip " port " port " user root no state tag NRKS label \"nr-ts\""
        }'
}
ts_rules() {
    tunnel=$1
    own=$2
    owner=$(ts_process) || return 1
    set -- $owner
    [ "$#" = 2 ] && ts_signed "$2" || return 1
    vpn=$(/sbin/route -n get 100.100.100.100 2>/dev/null | awk '$1=="interface:" && $2~/^utun[0-9]+$/{print $2;exit}')
    [ -n "$vpn" ] && [ "$vpn" != "$tunnel" ] || return 1
    lan=$(uplink)
    [ -n "$lan" ] || return 1
    overlay=$(/sbin/ifconfig "$vpn" | awk -v dev="$vpn" -v own="$own" '
        $1=="inet" && $2==own && $2~/^100\.[0-9]+\.[0-9]+\.[0-9]+$/ {
            split($2,a,/\./)
            if(a[2]+0>=64 && a[2]+0<=127) {
                print "pass out on " dev " inet from " $2 " to 100.64.0.0/10 no state tag NRKS label \"nr-ts\""; n++
            }
        }
        $1=="inet6" && $2~/^fd7a:115c:a1e0:[0-9a-fA-F:]+$/ {
            print "pass out on " dev " inet6 from " $2 " to fd7a:115c:a1e0::/48 no state tag NRKS label \"nr-ts\""
        }
        END {if(n!=1)exit 1}') || return 1
    tcp=$(ts_sockets "$1" | ts_transport "$1" "$lan" | sort -u)
    [ "$(ts_process)" = "$owner" ] || return 1
    printf '%s\n' "$overlay"
    if [ -n "$tcp" ]; then printf '%s\n' "$tcp"; fi
}
# Sample new SYNs as well as established sockets. Never give an extension
# a wildcard physical port or its own floating PF states.
refresh_ts() {
    [ -f "$dir/tailscale" ] && [ ! -e "$dir/blocked" ] || return 0
    iface=$(cat "$dir/tun")
    pid=$(cat "$dir/pid")
    extra=""
    if live_tun "$iface" "$pid"; then
        extra=$(ts_rules "$iface" "$(cat "$dir/tailscale")") || extra=""
    fi
    old=$(grep ' label "nr-ts"$' "$dir/source" || :)
    [ "$old" != "$extra" ] || return 0
    base=$(grep -v ' label "nr-ts"$' "$dir/source")
    if [ -n "$extra" ]; then base=$(printf '%s\n%s' "$extra" "$base"); fi
    owned || fail "PF ownership changed"
    apply_rules "$base"
    if live_tun "$iface" "$pid"; then publish "$iface" "$pid"; fi
}
recover_job() {
    same_session "$1" && owned || fail "session changed"
    before=$(cat "$dir/pid")
    [ "$before" = "$2" ] || exit 0
    info=$(/bin/launchctl print "$job") || fail "service unloaded"
    nowpid=$(printf '%s\n' "$info" | awk '$1=="pid" && $2=="=" {print $3;exit}')
    if [ -n "$3" ]; then
        [ "$nowpid" = "$before" ] && live_tun "$(cat "$dir/tun")" "$before" || fail "service changed"
        [ "$(uplink)" = "$3" ] || fail "uplink changed"
    else
        # An earlier attempt may have started this process and timed out before
        # its interface was up. Adopt only that recorded PID, never another.
        [ -z "$nowpid" ] || [ "$nowpid" = "$(cat "$dir/spawned" 2>/dev/null)" ] || fail "service replaced externally"
    fi
    fingerprint > "$dir/check" && cmp -s "$dir/check" "$dir/pinned" || fail "launch configuration changed"
    if [ -n "$3" ]; then
        # Recreate stale interface-bound transports without a PF gap.
        [ "$(uplink)" = "$3" ] || fail "uplink changed"
        /bin/launchctl kickstart -k "$job"
    elif [ -z "$nowpid" ]; then
        /bin/launchctl kickstart "$job"
    fi
    for _ in $(jot 40); do
        newpid=$(/bin/launchctl print "$job" | awk '$1=="pid" && $2=="=" {print $3;exit}')
        newtun=$(/sbin/ifconfig | awk '/^[^ ]/ && /^[a-z]/ {dev=$1;sub(/:$/,"",dev)}
            $1=="inet" && $2=="172.19.0.1" && dev~/^utun[0-9]+$/ {found=dev;n++}
            END {if(n==1)print found}')
        if [ -n "$newpid" ] && [ "$newpid" != "$before" ]; then echo "$newpid" > "$dir/spawned"; fi
        if [ -n "$newpid" ] && [ "$newpid" != "$before" ] && [ -n "$newtun" ] && live_tun "$newtun" "$newpid"; then
            oldtun=$(cat "$dir/tun")
            if [ "$newtun" != "$oldtun" ]; then
                replacement=$(sed -e '/ label "nr-ts"$/d' -e "s/ on $oldtun / on $newtun /g" "$dir/source")
                replace_rules "$newtun" "$newpid" "$replacement"
            else
                owned || fail "rules changed after restart"
                publish "$newtun" "$newpid"
            fi
            rm -f "$dir/spawned"
            refresh_ts
            return 0
        fi
        sleep .2
    done
    fail "recovery timed out"
}
verify() {
    owned && watching || return 1
    live_tun "$(cat "$dir/tun")" "$(cat "$dir/pid")"
}
# Publish a fresh observation only after checking this anchor, the process
# and the interface under the same session lock as recovery and release.
# Seconds this machine has been awake since boot. mach_absolute_time, the
# second value, does not advance during sleep, when no traffic can leave either.
awake() {
    /usr/sbin/sysctl -n kern.monotonicclock_usecs hw.tbfrequency 2>/dev/null | awk '
        NR==1 && NF==2 && $2~/^[0-9]+$/ {ticks=$2}
        NR==2 && $1~/^[0-9]+$/ && $1>0 {hz=$1}
        END {if(!ticks || !hz) exit 1; printf "%d\n", ticks/hz}'
}
# The limit is 180 awake seconds without a matching measurement. Sleep neither
# spends nor renews it. Any mismatch, clock reversal or unreadable value revokes.
region_expired() {
    [ -f "$dir/drift" ] || return 1
    [ ! -s "$dir/drift" ] || return 0
    last=$(stat -f %m "$dir/drift") || return 0
    age=$(($(date +%s)-last))
    [ "$age" -ge 0 ] || return 0
    up=$(awake) || { [ "$age" -ge 180 ]; return; }
    seen="" since="" checked=""
    if [ -f "$dir/evidence" ]; then
        read -r seen since checked < "$dir/evidence" || return 0
        [ "$up" -ge "$checked" ] && [ "$last" -ge "$seen" ] || return 0
    fi
    if [ "$last" != "$seen" ]; then
        # A new measurement arrived after the previous check, and no longer ago
        # than its wall-clock age. Use the later of these two lower bounds.
        since=$((up-age))
        if [ -n "$checked" ] && [ "$checked" -gt "$since" ]; then since=$checked; fi
    fi
    printf '%s %s %s\n' "$last" "$since" "$up" > "$dir/evidence"
    [ "$((up-since))" -ge 180 ]
}
attest() {
    verify || { rm -f "$dir/verified"; return 1; }
    cat "$dir/live" > "$dir/pulse" && chmod 644 "$dir/pulse" && mv -f "$dir/pulse" "$dir/verified"
}
if [ -n "${7:-}" ]; then
    same_session "$7" && verify && [ "$2" = "$(cat "$dir/tun")" ] && [ "$3" = "$(cat "$dir/pid")" ] || fail "lease identity changed"
fi
if [ -n "${6:-}" ]; then
    [ -f "$dir/source" ] && [ "$(cat "$dir/source")" = "$6" ] || fail "maintenance session changed"
fi
case "$1" in
arm)
    [ ! -e "$dir" ] || fail "existing session"
    layout || fail "unsupported PF root rules, priority or skip interfaces"
    current=$(rules)
    [ -z "$current" ] || fail "anchor already occupied"
    states=$("$pf" -ss)
    [ -z "$states" ] || fail "existing PF states; no states were flushed"
    live_tun "$2" "$3" || fail "TUN changed"
    # Compute the normalized expected rules before touching PF. Never adopt
    # another writer's rules as our own, even if readback initially fails.
    initial=$4
    if [ -n "${11:-}" ]; then
        [ -n "${8:-}" ] || fail "missing protection policy"
        extra=$(ts_rules "$2" "${11}") || fail "Tailscale system extension or route unavailable"
        initial=$(printf '%s\n%s' "$extra" "$initial")
    fi
    expected=$(printf '%s\n' "$initial" | "$pf" -nv -a "$anchor" -f -)
    printf '%s\n' "$expected" | grep -q 'nodalroute-lock' || fail "rule validation failed"
    mkdir "$dir"
    trap 'release || echo "Recovery required" >&2' EXIT
    fingerprint > "$dir/pinned" || fail "cannot pin launch configuration"
    # The service plan was checked before the authorization dialog. Compare
    # it with the exact launchd config pinned under lock, before enabling PF.
    if [ -n "${12:-}" ]; then
        [ -n "${8:-}" ] && [ "$(sed -n '3p' "$dir/pinned")" = "${12}" ] || fail "service configuration changed"
    fi
    printf '%s\n' "$initial" > "$dir/source"
    printf '%s\n' "$expected" > "$dir/rules"
    enable=$("$pf" -E 2>&1) || fail "cannot enable PF"
    token=$(printf '%s\n' "$enable" | awk -F: '$1~/^[[:space:]]*Token[[:space:]]*$/ && $2~/^[[:space:]]*[0-9]+[[:space:]]*$/ {gsub(/[[:space:]]/,"",$2);print $2;exit}')
    [ -n "$token" ] || fail "missing PF reference token"
    echo "$token" > "$dir/token"
    current=$(rules)
    [ -z "$current" ] || fail "anchor changed during activation"
    printf '%s\n' "$initial" | "$pf" -a "$anchor" -f -
    publish "$2" "$3"
    if [ -n "${8:-}" ]; then
        printf '%s\n' "$8" > "$dir/policy"
        chmod 644 "$dir/policy"
        if [ -n "${11:-}" ]; then printf '%s\n' "${11}" > "$dir/tailscale"; fi
        if [ "${9:-0}" = 1 ]; then touch "$dir/paused"; fi
        if [ "${10:-0}" -gt 0 ]; then
            touch "$dir/drift"
            chown "${10}" "$dir/drift"
        fi
    fi
    start_watch "${5:-}"
    attest || fail "postcondition failed"
    trap - EXIT
    ;;
watch)
    same_session "$2" || exit 1
    # Network notifications are hints. Resolve the physical IPv4 default
    # only on a change, not the route to a public address intercepted by TUN.
    listen() {
        /usr/bin/notifyutil -1 com.apple.system.config.network_change &
        listener=$!
    }
    close_listener() {
        # notifyutil can inherit an ignored TERM from Authorization Services.
        # It has no persistent state. Only terminate this shell's own child.
        if /bin/ps -p "$listener" -o ppid=,comm= | awk -v parent="$$" '
          $1==parent && $2=="/usr/bin/notifyutil" {ours=1} END {exit !ours}
        '; then
            kill -KILL "$listener" 2>/dev/null || true
        fi
    }
    listen
    trap close_listener EXIT
    bound=$(uplink)
    pending=""
    touch "$dir/started"
    tries=0; since=0; switches=0; window=0; ticks=0
    while same_session "$2" && read -r previous < "$dir/pid"; do
        if [ -s "$dir/policy" ]; then
            ticks=$((ticks+1))
            if [ -f "$dir/tailscale" ] || [ "$ticks" -ge 5 ] || { [ -s "$dir/drift" ] && [ ! -e "$dir/blocked" ]; }; then
                ticks=0
                /usr/bin/lockf -k -t 4 "$lock" /bin/sh "$dir/helper" pulse "$2" || :
            fi
            if [ -e "$dir/paused" ]; then sleep 2; continue; fi
        fi
        if ! kill -0 "$previous" 2>/dev/null; then
            now=$(date +%s)
            if [ "$((now-since))" -ge 60 ]; then tries=0; since=$now; fi
            if [ "$tries" -ge 3 ]; then sleep 2; continue; fi
            tries=$((tries+1))
            if /usr/bin/lockf -k -t 4 "$lock" /bin/sh "$dir/helper" recover "$2" "$previous"; then
                bound=$(uplink)
                pending=""
            else
                sleep 2
            fi
        elif [ -n "$pending" ] || ! kill -0 "$listener" 2>/dev/null; then
            if ! kill -0 "$listener" 2>/dev/null; then
                wait "$listener" || :
                listen
            fi
            current=$(uplink)
            if [ -z "$current" ] || [ "$current" = "$bound" ]; then
                pending=""
            elif [ -z "$bound" ]; then
                bound=$current
            elif [ "$current" != "$pending" ]; then
                pending=$current
            else
                now=$(date +%s)
                if [ "$((now-window))" -ge 60 ]; then switches=0; window=$now; fi
                if [ "$switches" -lt 3 ]; then
                    switches=$((switches+1))
                    if /usr/bin/lockf -k -t 4 "$lock" /bin/sh "$dir/helper" recover "$2" "$previous" "$current"; then
                        bound=$current
                        pending=""
                    fi
                fi
            fi
        fi
        sleep 2
    done
    exit 0;;
pulse)
    same_session "$2" || exit 1
    if region_expired && [ ! -e "$dir/blocked" ]; then
        rm -f "$dir/verified"
        owned || exit 1
        # The desktop can only revoke. Never read any user data as rules.
        # Strip peers and LAN exceptions even if TUN is currently down.
        denied=$(awk '/ label "nr-ts"$/ {next} /^pass out on / || /^block drop out quick /' "$dir/source")
        apply_rules "$denied"
        touch "$dir/blocked"
        if live_tun "$(cat "$dir/tun")" "$(cat "$dir/pid")"; then
            publish "$(cat "$dir/tun")" "$(cat "$dir/pid")"
        fi
    fi
    refresh_ts
    attest || exit 1;;
recover) recover_job "$2" "$3" "${4:-}";;
retarget)
    [ ! -e "$dir/policy" ] || fail "release the active policy first"
    verify && [ "$2" = "$(cat "$dir/tun")" ] && [ "$3" = "$(cat "$dir/pid")" ] || fail "session changed"
    replace_rules "$2" "$3" "$4";;
verify) attest || fail "rules, interface or session changed";;
release) release || fail "ownership conflict or incomplete release";;
*) fail "invalid operation";;
esac
printf 'ok\n'
