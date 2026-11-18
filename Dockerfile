FROM python:3.13-slim

# Scapy needs libpcap to compile the BPF filters used by sniff and arp_scan.
# The WiFi tools use iw and ip to read and set an interface's mode and channel.
# socat forwards the HTTP port from the ZeroTier address to loopback.
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev iw iproute2 socat && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir uv
# Only started when TS_AUTHKEY is set.
COPY --from=tailscale/tailscale:stable /usr/local/bin/tailscaled /usr/local/bin/tailscale /usr/local/bin/
# Only started when ZT_NETWORK_ID is set. zerotier-cli is the same binary under another name.
COPY --from=zerotier/zerotier:latest /usr/sbin/zerotier-one /usr/sbin/
RUN ln -s zerotier-one /usr/sbin/zerotier-cli

WORKDIR /app
COPY pyproject.toml uv.lock ./
# Dependencies first, so source edits do not rebuild that layer.
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

COPY docker-entrypoint.sh /usr/local/bin/

ENV REAPR_CAPTURES=/captures
VOLUME /captures
ENTRYPOINT ["docker-entrypoint.sh"]
