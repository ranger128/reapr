#!/bin/sh
# Joins the tailnet when TS_AUTHKEY is set, then runs reapr.
set -e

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

      # The HTTP server stays on loopback, and Tailscale forwards its port from the tailnet.
      http= port=8000 prev=
      for arg in "$@"; do
        case "$arg" in --http) http=1 ;; --port=*) port=${arg#--port=} ;; esac
        if [ "$prev" = --port ]; then port=$arg; fi
        prev=$arg
      done
      tailscale serve reset
      if [ -n "$http" ]; then
        tailscale serve --bg --tcp "$port" "tcp://127.0.0.1:$port"
        echo "reapr: on the tailnet at http://$(tailscale ip -4):$port/mcp"
      fi
    fi
  } >&2
fi

exec /app/.venv/bin/reapr "$@"
