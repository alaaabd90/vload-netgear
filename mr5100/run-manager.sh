#!/bin/sh
LOG=/mnt/userrw/vload-diag/manager.log
mkdir -p /mnt/userrw/vload-diag
echo "=== run-manager $(date) ===" >> "$LOG"
IP=
i=0
while [ "$i" -lt 120 ]; do
  for path in /sys/class/net/*/bridge; do
    [ -d "$path" ] || continue
    name=${path#/sys/class/net/}; name=${name%/bridge}
    addr=$(ip -4 -o addr show dev "$name" 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')
    case "$addr" in
      192.168.*|10.*|172.16.*|172.17.*|172.18.*|172.19.*|172.2[0-9].*|172.3[01].*) IP=$addr; break;;
    esac
  done
  [ -n "$IP" ] && break
  i=$((i + 1))
  sleep 1
done
if [ -z "$IP" ]; then
  echo "FAIL: no private bridge IP after 120s" >> "$LOG"
  ip addr >> "$LOG" 2>&1
  exit 1
fi
echo "binding $IP:8787" >> "$LOG"
exec /opt/vload-netgear/vload-netgear --listen "$IP:8787" --data /mnt/userrw/vload-netgear --core /opt/vload-netgear/vload-netgear-engine --device-tls --network-helper /opt/vload-netgear/router-network.sh >> "$LOG" 2>&1
