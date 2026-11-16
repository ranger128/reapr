FROM python:3.13-slim

# Scapy needs libpcap to compile the BPF filters used by sniff and arp_scan.
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir uv

WORKDIR /app
COPY pyproject.toml uv.lock ./
# Dependencies first, so source edits do not rebuild that layer.
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev

ENV REAPR_CAPTURES=/captures
VOLUME /captures
ENTRYPOINT ["/app/.venv/bin/reapr"]
