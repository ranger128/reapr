#!/bin/sh
# Joins the tailnet when TS_AUTHKEY is set and the ZeroTier network when ZT_NETWORK_ID is set, then runs reapr.
set -e

# The HTTP server stays on loopback, and each overlay forwards its port to it.
http= port=8000 prev=
for arg in "$@"; do
  case "$arg" in --http) http=1 ;; --port=*) port=${arg#--port=} ;; esac
  if [ "$prev" = --port ]; then port=$arg; fi
  prev=$arg
done

if [ -n "$TS_AUTHKEY" ]; then
  # Everything here logs to stderr: in stdio mode stdout carries the MCP protocol.
  {
    if ip link show tailscale0 >/dev/null 2>&1; then
      echo "reapr: tailscale0 already exists, so this host is already running Tailscale. Not starting a second one."
    else
      # Without /dev/net/tun there is no tailscale0 interface, but the tailnet can still reach this container.
      if [ -c /dev/net/tun ]; then tun=tailscale0; else tun=userspace-networking; fi
      tailscaled --tun="$tun" --statedir=/var/lib/tailscale &
      until [ -S /var/run/tailscale/tailscaled.sock ]; do sleep 0.2; done
      tailscale up --timeout=60s --authkey="$TS_AUTHKEY" --hostname="${TS_HOSTNAME:-reapr}"

      tailscale serve reset
      if [ -n "$http" ]; then
        tailscale serve --bg --tcp "$port" "tcp://127.0.0.1:$port"
        echo "reapr: on the tailnet at http://$(tailscale ip -4):$port/mcp"
      fi
    fi
  } >&2
fi

# Forwards the HTTP port from a ZeroTier address to the loopback server.
zt_expose() {
  if [ -n "$http" ]; then
    socat "TCP-LISTEN:$port,bind=$1,fork,reuseaddr" "TCP:127.0.0.1:$port" &
    echo "reapr: on ZeroTier at http://$1:$port/mcp"
  else
    echo "reapr: on ZeroTier as $1"
  fi
}

if [ -n "$ZT_NETWORK_ID" ]; then
  {
    if ls /sys/class/net | grep -q '^zt'; then
      # shortcut: the host's zt interfaces cannot be told apart by network without its ZeroTier token, so every one
      # of them is used; read the token from the host's /var/lib/zerotier-one if the host is on several networks.
      ips=$(ip -4 -o addr show | awk '$2 ~ /^zt/ {sub(/\/.*/, "", $4); print $4}')
      echo "reapr: this host already runs ZeroTier, so reapr uses the host's ZeroTier address instead of joining a second time."
      if [ -z "$ips" ]; then echo "reapr: the host's zt interface has no IPv4 address yet. Restart reapr once it has one."; fi
      for ip4 in $ips; do zt_expose "$ip4"; done
    elif [ ! -c /dev/net/tun ]; then
      echo "reapr: ZeroTier needs /dev/net/tun (add --device /dev/net/tun). Not joining $ZT_NETWORK_ID."
    else
      zerotier-one -d
      until node=$(zerotier-cli info 2>/dev/null | awk '$2 == "info" {print $3}') && [ -n "$node" ]; do sleep 0.2; done
      zerotier-cli join "$ZT_NETWORK_ID" >/dev/null
      echo "reapr: ZeroTier node $node joining network $ZT_NETWORK_ID. Unless the network is public, authorize $node in ZeroTier Central."

      # In the background so reapr starts at once; the address only arrives after authorization.
      (
        # Log each change, so the logs show whether the node is stuck offline (no route to ZeroTier) or waiting for approval.
        last=
        until ip4=$(zerotier-cli get "$ZT_NETWORK_ID" ip4 2>/dev/null | grep -Eom1 '^[0-9]+(\.[0-9]+){3}') ; do
          now="node $(zerotier-cli info 2>/dev/null | awk '{print $5}'), network $(zerotier-cli get "$ZT_NETWORK_ID" status 2>/dev/null)"
          if [ "$now" != "$last" ]; then echo "reapr: ZeroTier $now"; last=$now; fi
          sleep 2
        done
        zt_expose "$ip4"
      ) &
    fi
  } >&2
fi

exec /app/.venv/bin/reapr "$@"
