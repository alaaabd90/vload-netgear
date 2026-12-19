#!/bin/sh
# Reserved rules plus saved/restored bridge compatibility settings.
# Never flush vendor tables or change default routes.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
state=/run/vload-netgear-network
bridge_state=/run/vload-netgear-bridge
chain=VLOAD_NG_TP
chain6=VLOAD_NG_V6
table=21997
priority=10997
mark=0x560000/0xff0000

restore_bridge() {
 [ -f "$bridge_state" ] || return 0
 # The global value is saved first and restored first. Other bridges retain
 # their filtering through per-bridge overrides while the global switch is off.
 while read -r path value extra; do
  [ -z "${extra:-}" ] || return 1
  case "$value" in 0|1) ;; *) return 1;; esac
  case "$path" in
   /proc/sys/net/bridge/bridge-nf-call-iptables) ;;
   /sys/class/net/*/bridge/nf_call_iptables)
    name=${path#/sys/class/net/};name=${name%/bridge/nf_call_iptables}
    case "$name" in ''|*[!a-zA-Z0-9_.:-]*) return 1;; esac
    # An interface removed while running no longer has a setting to restore.
    [ -e "$path" ] || continue;;
   *) return 1;;
  esac
  printf '%s\n' "$value" > "$path" || return 1
  [ "$(cat "$path")" = "$value" ] || return 1
 done < "$bridge_state"
 rm -f "$bridge_state"
}

prepare_bridge() {
 needed=0
 for iface do [ ! -d "/sys/class/net/$iface/bridge" ] || needed=1; done
 [ "$needed" = 1 ] || return 0
 global=/proc/sys/net/bridge/bridge-nf-call-iptables
 [ -f "$global" ] || return 0
 [ ! -e "$bridge_state" ] || return 1
 previous=$(cat "$global")
 case "$previous" in 0|1) ;; *) return 1;; esac
 for directory in /sys/class/net/*/bridge; do
  [ -d "$directory" ] || continue
  [ -f "$directory/nf_call_iptables" ] || return 1
 done
 tmpbridge="${bridge_state}.tmp"
 printf '%s %s\n' "$global" "$previous" > "$tmpbridge"
 for path in /sys/class/net/*/bridge/nf_call_iptables; do
  [ -f "$path" ] || continue
  value=$(cat "$path");case "$value" in 0|1) ;; *) return 1;; esac
  printf '%s %s\n' "$path" "$value" >> "$tmpbridge"
 done
 mv "$tmpbridge" "$bridge_state"
 # Keep filtering enabled on unrelated bridges when it was enabled globally.
 while read -r path value; do
  [ "$path" != "$global" ] || continue
  name=${path#/sys/class/net/};name=${name%/bridge/nf_call_iptables}
  desired=$value
  [ "$previous" = 0 ] || desired=1
  for iface do [ "$name" != "$iface" ] || desired=0; done
  printf '%s\n' "$desired" > "$path" || return 1
  [ "$(cat "$path")" = "$desired" ] || return 1
 done < "$bridge_state"
 printf '0\n' > "$global"
 [ "$(cat "$global")" = 0 ]
}

# Only adjust TCP autotuning maxima. The memory allocator still grows sockets on demand.
tcp_state=/run/vload-netgear-tcp
tcp_root=/proc/sys/net/ipv4
restore_tcp() {
 [ -f "$tcp_state" ] || return 0
 while read -r knob low initial old extra; do
  case "$knob" in tcp_rmem|tcp_wmem) ;; *) return 1;; esac
  case "$low:$initial:$old" in *[!0-9:]*|:*|*::*|*:) return 1;; esac
  [ -z "$extra" ] || return 1
  set -- $(cat "$tcp_root/$knob")
  [ "$#" = 3 ] || return 1
  a=$1 b=$2 c=$3
  # Do not undo a change made by another service.
  if [ "$a $b $c" = "$low $initial 4194304" ]; then
   printf '%s %s %s\n' "$low" "$initial" "$old" > "$tcp_root/$knob" || return 1
   set -- $(cat "$tcp_root/$knob")
  [ "$#" = 3 ] || return 1
  a=$1 b=$2 c=$3
   [ "$a $b $c" = "$low $initial $old" ] || return 1
  fi
 done < "$tcp_state"
 rm -f "$tcp_state"
}
prepare_tcp() {
 available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
 case "$available" in ''|*[!0-9]*) return 0;; esac
 [ "$available" -ge 98304 ] || return 0
 for knob in tcp_rmem tcp_wmem; do
  [ "$knob" = tcp_rmem ] || [ "$large_tcp" = 1 ] || continue
  [ -w "$tcp_root/$knob" ] || continue
  set -- $(cat "$tcp_root/$knob")
  [ "$#" = 3 ] || continue
  low=$1 initial=$2 old=$3
  [ "$old" = 1048576 ] || continue
  line="$knob $low $initial $old"
  if [ ! -f "$tcp_state" ] || ! grep -Fxq "$line" "$tcp_state"; then
   printf '%s\n' "$line" >> "$tcp_state" || return 1
  fi
  printf '%s %s %s\n' "$low" "$initial" 4194304 > "$tcp_root/$knob" || continue
  set -- $(cat "$tcp_root/$knob")
  [ "$*" = "$low $initial 4194304" ] || echo "$knob readback mismatch" >&2
 done
 return 0
}

# A session-only receive batching trial. Never change a second data
# interface or override a factory-enabled/fixed feature.
select_batch() {
 case "$1" in
  hw) batch_state=/run/vload-netgear-hw; option=rx-gro-hw; feature_key=rx-gro-hw:;;
  gro) batch_state=/run/vload-netgear-gro; option=gro; feature_key=generic-receive-offload:;;
  tx) batch_state=/run/vload-netgear-tx; option=tx-tcp-segmentation; feature_key=tx-tcp-segmentation:;;
  *) return 1;;
 esac
}
batch_dev() {
 if [ "$option" = tx-tcp-segmentation ]; then
  if [ -n "${wifi_target:-}" ]; then [ "$1" = "$wifi_target" ] && wifi_name "$1"; return $?; fi
  case "$1" in eth[0-9]) return 0;; *) return 1;; esac
 fi
 case "$1" in rmnet_data[0-9]|rmnet_data[0-9][0-9]|rmnet[0-9]|rmnet[0-9][0-9]) ;; *) return 1;; esac
}
batch_read() {
 /usr/sbin/ethtool -k "$1" 2>/dev/null | awk -v key="$feature_key" '$1==key && ($2=="on" || $2=="off"){if ($2=="off" && $3=="[requested") {print "unsupported";exit} print $2 ($3=="[fixed]"?"-fixed":"");exit}'
}
batch_restore() {
 [ -e "$batch_state" ] || return 0
 read -r dev idx extra < "$batch_state" || return 1
 batch_dev "$dev" && [ -z "$extra" ] || return 1
 case "$idx" in ''|*[!0-9]*) return 1;; esac
 if [ -e "/sys/class/net/$dev/ifindex" ]; then
  current=$(cat "/sys/class/net/$dev/ifindex") || return 1
  if [ "$current" = "$idx" ]; then
   case "$(batch_read "$dev")" in
    off|off-fixed) ;;
    on|unsupported) /usr/sbin/ethtool -K "$dev" "$option" off >/dev/null 2>&1 || return 1
        [ "$(batch_read "$dev")" = off ] || return 1;;
    *) return 1;;
   esac
  fi
 fi
 rm -f "$batch_state"
}
# Only expose aggregate counters from the selected cellular interface.
hw_stats() {
 printf 'ifindex %s\n' "$(cat "/sys/class/net/$1/ifindex")"
 for count in rx_bytes rx_packets rx_dropped; do
  printf '%s %s\n' "$count" "$(cat "/sys/class/net/$1/statistics/$count")"
 done
 /usr/sbin/ethtool -S "$1" 2>/dev/null | awk '
  $NF ~ /^[0-9]+$/ {
   if ($0 ~ /Coalescing TCP bytes:/) print "tcp_bytes", $NF
   if ($0 ~ /Coalescing TCP frames:/) print "tcp_frames", $NF
   if ($0 ~ /Coalescing packets received:/) print "coal_rx", $NF
   if ($0 ~ /Coalescing checksum errors:/) print "coal_errors", $NF
   if ($0 ~ /Coalescing packet reconstructs:/) print "reconstructed", $NF
  }'
}
batch_trial() {
 [ -f "$state" ] || return 1
 if [ "$1" = batch-restore ]; then batch_restore || return 1; echo restored; return 0; fi
 if [ -e "$batch_state" ]; then
  read -r dev idx extra < "$batch_state" || return 1
  batch_dev "$dev" && [ -z "$extra" ] && [ "$(cat "/sys/class/net/$dev/ifindex")" = "$idx" ] && [ "$(batch_read "$dev")" = on ] || return 1
  if [ "$1" = batch-stats ]; then hw_stats "$dev"; return $?; fi
  echo testing; return 0
 fi
 dev=
 for path in /sys/class/net/*; do
  name=${path##*/}
  batch_dev "$name" || continue
  [ "$(cat "$path/carrier" 2>/dev/null)" = 1 ] || continue
  counter=rx_bytes
  if [ "$option" = tx-tcp-segmentation ]; then
   counter=tx_bytes
   linked=0
   while IFS= read -r parent; do
    case "$parent" in ''|*[!a-zA-Z0-9_.:-]*) return 1;; esac
    if [ "$parent" = "$name" ] || [ -e "/sys/class/net/$parent/brif/$name" ]; then linked=1; fi
   done < "$state"
   [ "$linked" = 1 ] || continue
  fi
  case "$(cat "$path/statistics/$counter" 2>/dev/null)" in 0|'') continue;; esac
  if [ -n "$dev" ]; then echo ambiguous; return 0; fi
  dev=$name
 done
 if [ -z "$dev" ]; then echo unavailable; return 0; fi
 if [ "$1" = batch-stats ]; then hw_stats "$dev"; return $?; fi
 feature=$(batch_read "$dev")
 case "$feature" in
  off) ;;
  on|on-fixed|off-fixed|unsupported) echo "$feature"; return 0;;
  *) echo unavailable; return 0;;
 esac
 if [ "$option" = tx-tcp-segmentation ]; then
  /usr/sbin/ethtool -k "$dev" 2>/dev/null | awk '
   $1=="tx-scatter-gather:" && $2=="on"{sg=1}
   ($1=="tx-checksum-ip-generic:" || $1=="tx-checksum-ipv4:") && $2=="on"{sum=1}
   END{exit !(sg && sum)}' || { echo unsupported; return 0; }
 fi
 if [ "$option" = rx-gro-hw ]; then
  # Only try the stock driver path with existing receive checksum support.
  # Do not change checksum, LRO, software GRO, modem configuration or firmware.
  /usr/sbin/ethtool -k "$dev" 2>/dev/null | awk '
   ($1=="rx-checksumming:" || $1=="rx-checksum:") && $2=="on"{csum=1}
   $1=="large-receive-offload:" && $2=="on"{lro=1}
   END{exit !(csum && !lro)}' || { echo unsupported; return 0; }
 fi
 if [ "$1" = batch-check ]; then echo off; return 0; fi
 idx=$(cat "/sys/class/net/$dev/ifindex") || return 1
 umask 077
 printf '%s %s\n' "$dev" "$idx" > "$batch_state.tmp" && mv "$batch_state.tmp" "$batch_state" || return 1
 if /usr/sbin/ethtool -K "$dev" "$option" on >/dev/null 2>&1 && [ "$(batch_read "$dev")" = on ]; then
  echo testing
 else
  batch_restore || return 1
  echo unsupported
 fi
}

wifi_name() {
 case "$1" in
  wlan[0-9]|wlan[0-9][0-9]|ath[0-9]|ath[0-9][0-9]|wifi[0-9]|ap[0-9]) return 0;;
  *) return 1;;
 esac
}
wifi_restore() {
 failed=0
 for file in /run/vload-netgear-wifi-*; do
  [ -f "$file" ] || continue
  (
   wifi_target=${file##*wifi-}
   wifi_name "$wifi_target" || exit 1
   select_batch tx
   batch_state=$file
   batch_restore
  ) || failed=1
 done
 return "$failed"
}
wifi_trial() {
 [ -f "$state" ] || return 1
 if [ "$1" = wifi-restore ]; then wifi_restore || return 1; echo restored; return 0; fi
 for path in /sys/class/net/*; do
  radio=${path##*/}
  wifi_name "$radio" || continue
  # Scope each change to one LAN port. Never infer a band from the index.
  result=$(
   wifi_target=$radio
   select_batch tx
   batch_state=/run/vload-netgear-wifi-$radio
   batch_trial "batch-${1#*-}"
  ) || return 1
  [ "$result" = unavailable ] || printf '%s %s\n' "$radio" "$result"
 done
}

cleanup() {
 [ -f "$state" ] || { restore_bridge || return 1; restore_tcp; return $?; }
 # File is created by this root-only helper and contains validated interface names.
 while IFS= read -r iface; do
  case "$iface" in ''|*[!a-zA-Z0-9_.:-]*) return 1;; esac
  while iptables -w 5 -t mangle -C PREROUTING -i "$iface" -j "$chain" 2>/dev/null; do
   iptables -w 5 -t mangle -D PREROUTING -i "$iface" -j "$chain" || return 1
  done
  while ip6tables -w 5 -t filter -C FORWARD -i "$iface" -j "$chain6" 2>/dev/null; do
   ip6tables -w 5 -t filter -D FORWARD -i "$iface" -j "$chain6" || return 1
  done
 done < "$state"
 if iptables -w 5 -t mangle -S "$chain" >/dev/null 2>&1; then
  iptables -w 5 -t mangle -F "$chain" && iptables -w 5 -t mangle -X "$chain" || return 1
 fi
 if ip6tables -w 5 -t filter -S "$chain6" >/dev/null 2>&1; then
  ip6tables -w 5 -t filter -F "$chain6" && ip6tables -w 5 -t filter -X "$chain6" || return 1
 fi
 ip -4 rule del priority "$priority" fwmark "$mark" lookup "$table" 2>/dev/null || true
 ip -4 route del local 0.0.0.0/0 dev lo table "$table" 2>/dev/null || true
 # A failed delete may mean the object is already absent. Verify that rather
 # than discarding ownership state when a command or kernel operation failed.
 rules="$(ip -4 rule show)" || return 1
 routes="$(ip -4 route show table all)" || return 1
 rules4="$(iptables -w 5 -t mangle -S)" || return 1
 rules6="$(ip6tables -w 5 -t filter -S)" || return 1
 printf '%s\n' "$rules" | grep -Eq "^${priority}:|lookup ${table}( |$)" && return 1
 printf '%s\n' "$routes" | grep -Eq "table ${table}( |$)" && return 1
 printf '%s\n' "$rules4" | grep -Eq "^-N ${chain}$| -j ${chain}( |$)" && return 1
 printf '%s\n' "$rules6" | grep -Eq "^-N ${chain6}$| -j ${chain6}( |$)" && return 1
 restore_bridge || return 1
 rm -f "$state" "${bridge_state}.tmp"
 restore_tcp || return 1
}

case "${1:-}" in
 hw-check|hw-enable|hw-restore|hw-stats|gro-check|gro-enable|gro-restore|tx-check|tx-enable|tx-restore) select_batch "${1%%-*}"; batch_trial "batch-${1#*-}"; exit $?;;
 wifi-check|wifi-enable|wifi-restore) wifi_trial "$1"; exit $?;;
 stop) rc=0; select_batch hw; batch_restore || rc=1; wifi_restore || rc=1; select_batch tx; batch_restore || rc=1; select_batch gro; batch_restore || rc=1; cleanup; exit "$rc";;
 repair-rx) [ -f "$state" ] || exit 1; umask 077; large_tcp=0; prepare_tcp; exit $?;;
 start) shift;;
 *) echo 'expected start PORT INTERFACE... or stop' >&2; exit 2;;
esac
[ "$(id -u)" = 0 ] || exit 1
port="${1:-}";shift
case "$port" in ''|*[!0-9]*) exit 2;; esac
[ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || exit 2
large_tcp=0
intercept_dns=0
if [ "${1:-}" = --dns ]; then intercept_dns=1; shift; fi
if [ "${1:-}" = --large-tcp ]; then large_tcp=1; shift; fi
[ "$#" -gt 0 ] || exit 2
for iface do
 case "$iface" in ''|lo|*[!a-zA-Z0-9_.:-]*) exit 2;; esac
 ip link show dev "$iface" >/dev/null 2>&1 || exit 2
done
[ ! -e "$state" ] || { echo 'network state already exists; stop first' >&2; exit 1; }
iptables -w 5 -t mangle -S "$chain" >/dev/null 2>&1 && exit 1
ip6tables -w 5 -t filter -S "$chain6" >/dev/null 2>&1 && exit 1
[ -z "$(ip -4 route show table "$table" 2>/dev/null || true)" ] || exit 1
ip -4 rule show | grep -Eq "^${priority}:|lookup ${table}( |$)" && exit 1
for file in /run/vload-netgear-wifi-*; do [ ! -e "$file" ] || exit 1; done
[ ! -e /run/vload-netgear-hw ] && [ ! -e /run/vload-netgear-gro ] && [ ! -e /run/vload-netgear-tx ] || exit 1
[ ! -e "$tcp_state" ] || exit 1
umask 077
printf '%s\n' "$@" > "$state"
trap 'cleanup' EXIT
trap 'exit 1' HUP INT TERM
prepare_bridge "$@"
prepare_tcp
iptables -w 5 -t mangle -N "$chain"
ip6tables -w 5 -t filter -N "$chain6"
# IPv6 forwarding is blocked while IPv4-only interception is active. This
# avoids bypassing the proxy; IPv6 router management and core OUTPUT are intact.
ip6tables -w 5 -t filter -A "$chain6" -j REJECT
ip -4 route add local 0.0.0.0/0 dev lo table "$table"
ip -4 rule add priority "$priority" fwmark "$mark" lookup "$table"
# FakeIP TCP always uses this same target, including DNS. No local
# exemption overlaps the synthetic range. Keep other traffic on the normal path.
iptables -w 5 -t mangle -A "$chain" -d 198.18.0.0/15 -p tcp -j TPROXY --on-ip 127.0.0.1 --on-port "$port" --tproxy-mark "$mark"
if [ "$intercept_dns" = 1 ]; then
 # Capture LAN DNS before the local-address bypass, including queries sent
 # to the router itself. Core-originated DNS uses OUTPUT and is untouched.
 for protocol in tcp udp; do
  iptables -w 5 -t mangle -A "$chain" -p "$protocol" --dport 53 -j TPROXY --on-ip 127.0.0.1 --on-port "$port" --tproxy-mark "$mark"
 done
fi
# Leave router management, local networks, multicast and link-local untouched.
for destination in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
 iptables -w 5 -t mangle -A "$chain" -d "$destination" -j RETURN
done
for protocol in tcp udp; do
 iptables -w 5 -t mangle -A "$chain" -p "$protocol" -j TPROXY --on-ip 127.0.0.1 --on-port "$port" --tproxy-mark "$mark"
done
for iface do
 ip6tables -w 5 -t filter -I FORWARD 1 -i "$iface" -j "$chain6"
 iptables -w 5 -t mangle -I PREROUTING 1 -i "$iface" -j "$chain"
done
trap - EXIT HUP INT TERM
