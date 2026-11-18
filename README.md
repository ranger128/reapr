# reapr

[![CI](https://github.com/ranger128/reapr/actions/workflows/ci.yml/badge.svg)](https://github.com/ranger128/reapr/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)

**Scapy as a toolbox for AI agents, served over [MCP](https://modelcontextprotocol.io).**

reapr exposes [Scapy](https://scapy.net) as 30 small tools for discovery, probing, capture, pcap analysis, WiFi, Bluetooth LE and raw packets. Each tool does one job and returns flat rows that feed the next tool, so agents can compose them into whatever they need.

> [!WARNING]
> reapr sends and captures real traffic. Use it only on networks you own or are authorized to test. The MCP server has **no authentication**, so keep it on loopback or behind your tailnet's access rules.

## Requirements

- A **Linux** host with Docker. reapr needs host networking, which Docker Desktop on macOS and Windows does not provide.
- For WiFi tools: an adapter that supports monitor mode. For Bluetooth tools: an adapter the host exposes as `hciN`. A spare USB adapter is best for both.

## Quick start

```sh
git clone https://github.com/ranger128/reapr.git && cd reapr
docker build -t reapr .
```

Then either let your MCP client start the container over **stdio** (below), or run a long-lived **HTTP** server at `http://127.0.0.1:8000/mcp`:

```sh
docker compose up --build -d
```

Saved pcaps go in `./captures` either way.

## Connect a client

The stdio command every client runs is:

```sh
docker run -i --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN -v "$PWD/captures:/captures" reapr
```

Host networking lets Scapy use the host's real interfaces, and `NET_RAW` and `NET_ADMIN` allow raw sockets, capture and adapter changes. No other privileges are needed.

### Claude Code

```sh
# stdio
claude mcp add reapr -- docker run -i --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN -v "$PWD/captures:/captures" reapr
# HTTP
claude mcp add --transport http reapr http://127.0.0.1:8000/mcp
```

### opencode

In `opencode.json` (current config format; see the [opencode MCP docs](https://opencode.ai/docs/mcp-servers/), as older versions put servers directly under `mcp`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      // stdio
      "reapr": {
        "type": "local",
        "command": ["docker", "run", "-i", "--rm", "--network", "host",
                    "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                    "-v", "/absolute/path/to/captures:/captures", "reapr"]
      }
      // HTTP: "reapr": { "type": "remote", "url": "http://127.0.0.1:8000/mcp", "oauth": false }
    }
  }
}
```

### Docker Agent

Add reapr as a toolset in your agent YAML, then run it with `docker agent run agent.yaml`:

```yaml
agents:
  root:
    model: openai/gpt-5-mini
    instruction: You investigate networks with the reapr tools.
    toolsets:
      # stdio
      - type: mcp
        command: docker
        args: ["run", "-i", "--rm", "--network", "host", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
               "-v", "/absolute/path/to/captures:/captures", "reapr"]
      # HTTP, instead of the above:
      # - type: mcp
      #   remote:
      #     url: http://127.0.0.1:8000/mcp
      #     transport_type: streamable
```

### Other clients

Use the same `docker` command and arguments in your client's `mcpServers` config, or point it at `http://127.0.0.1:8000/mcp`.

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `--http` | off | Serve streamable HTTP instead of stdio. |
| `--host`, `--port` | `127.0.0.1`, `8000` | HTTP bind address and port. |
| `REAPR_CAPTURES` | `/captures` in the image | Directory for saved pcaps. |
| `TS_AUTHKEY` | unset | Tailscale auth key. Tailscale only starts when this is set. |
| `TS_HOSTNAME` | `reapr` | Node name on the tailnet. |
| `ZT_NETWORK_ID` | unset | ZeroTier network to join. ZeroTier only starts when this is set. |
| `REAPR_UPLOAD_URL` | unset | Where `pcap_upload` and streaming captures POST, with `{filename}` standing for the file or chunk name. Uploads are off while unset. |
| `REAPR_UPLOAD_URL_NETWORK`, `_WIFI`, `_BLUETOOTH` | unset | A destination of its own for one kind of data. A kind without one uses `REAPR_UPLOAD_URL`. |
| `REAPR_UPLOAD_TOKEN` | unset | Sent as `Authorization: Bearer <token>` with each upload. |

### Uploading pcaps

`pcap_upload` sends a saved pcap to any HTTP endpoint you run or use. For each upload reapr makes one request:

```http
POST <the URL for the pcap's kind, with {filename} replaced by the URL-encoded pcap name>
Content-Type: application/octet-stream
Authorization: Bearer <REAPR_UPLOAD_TOKEN>   (only when set)

<the pcap file's raw bytes>
```

Each capture is one kind of data: `network` (wired and other IP interfaces), `wifi` (802.11 frames from a monitor-mode adapter) or `bluetooth` (HCI traffic and LE advertisements). reapr tells them apart by the pcap's link type, or for a streaming capture by its interface, and sends each kind to `REAPR_UPLOAD_URL_<KIND>` when set, otherwise to `REAPR_UPLOAD_URL`. So, for example, each kind can land in its own Foundry dataset, while one shared URL still works. Results report the `kind`.

Any 2xx answer counts as success; anything else is reported back with the start of the response body. The agent only names the pcap, so the URL and token never reach it. Query parameters in the URL are kept, so receivers that need extra options can take them there. Compose passes both variables from `.env`; for stdio, add `-e REAPR_UPLOAD_URL -e REAPR_UPLOAD_TOKEN` (and any `-e REAPR_UPLOAD_URL_<KIND>`) to `docker run`.

### Background captures and streaming

`capture` and `capture_start` take any interface from `iface_list`: a network interface, a WiFi adapter (in monitor mode to record raw 802.11 frames) or a Bluetooth adapter, which records its HCI traffic while scanning passively, so every LE advertisement heard is in the pcap. BPF `filter`s do not apply to Bluetooth.

`capture_start` starts a capture and returns at once, so the agent can keep working (for example on a second interface) while it runs. `capture_list` shows progress and `capture_stop` ends it. Without `upload` it saves a pcap the pcap tools can read even mid-capture. With `upload: true` it POSTs a chunk every `chunk_seconds` to the URL for its kind, named `<id>-<seq>.pcap` or `.json`:

- `format: "pcap"` sends each chunk as a pcap file (`Content-Type: application/vnd.tcpdump.pcap`).
- `format: "json"` sends `{"records": [...]}` (`application/json`), one record per packet with `capture`, `index`, `time` (epoch seconds), `src`, `dst`, `proto`, `sport`, `dport`, `length`, `summary` and `raw` (the packet bytes, base64).

Each capture stops at `max_seconds` (default an hour) and a saved one at 1 GiB, at most four run at once, and they end when the container stops. Failed chunks are retried each round, and beyond eight waiting chunks the oldest is dropped (`capture_list` counts them).

### Tailscale

To reach reapr from your other devices, set `TS_AUTHKEY` in `.env` (copy [`.env.example`](.env.example)) and run `docker compose up --build -d`. The server is then available at `http://reapr:8000/mcp` on your tailnet. It still listens only on loopback, so it is not exposed to the LAN, and the node's identity persists in the `tailscale` volume. For stdio, add `-e TS_AUTHKEY --device /dev/net/tun -v reapr-tailscale:/var/lib/tailscale` to `docker run`. If the host already runs Tailscale, reapr leaves it alone and does not start its own.

### ZeroTier

ZeroTier has no auth key: a node joins with the network ID and then has to be authorized on the network's controller, unless the network is public. Set `ZT_NETWORK_ID` in `.env`, run `docker compose up --build -d`, and authorize the node ID from the logs (`docker compose logs reapr`) in ZeroTier Central. Once authorized, the logs show `http://<zerotier ip>:8000/mcp`; reapr still listens on loopback and only that ZeroTier address is forwarded to it. The identity persists in the `zerotier` volume, so authorization is needed once. For stdio, add `-e ZT_NETWORK_ID --device /dev/net/tun -v reapr-zerotier:/var/lib/zerotier-one` to `docker run`. If the host already runs ZeroTier, reapr does not join again: it serves on the host's ZeroTier address instead and logs that URL. If no node shows up to authorize, check the logs: `node OFFLINE` means the container cannot reach ZeroTier over UDP 9993, and no ZeroTier lines at all means `ZT_NETWORK_ID` did not reach the container or the image needs rebuilding.

## Tools

Tools are named `<noun>_<verb>`: `list` shows what this machine has, `set` changes it, `scan` finds things, `probe` tests targets you name and `query` asks one question. Each tool's MCP description documents its parameters, and the shared conventions are in [docs/tools.md](docs/tools.md).

| Area | Tools |
| --- | --- |
| Interfaces (network, WiFi and Bluetooth) | `iface_list`, `iface_set` |
| Discovery | `arp_scan`, `ping_scan`, `dhcp_scan`, `mdns_scan`, `ssdp_scan` |
| Probes and queries | `ping`, `tcp_probe`, `udp_probe`, `dns_query`, `mdns_query`, `traceroute` |
| Capture and pcaps | `capture`, `capture_start`, `capture_list`, `capture_stop`, `pcap_list`, `pcap_stats`, `pcap_flows`, `pcap_filter`, `pcap_read`, `decode`, `pcap_upload` |
| WiFi | `wifi_scan`, `wifi_client_scan` |
| Bluetooth LE | `ble_scan` |
| Raw packets | `craft`, `send`, `send_recv` |

Every error reads `<what went wrong>. Fix: <what to do>`, whichever tool raised it.

A typical chain: `iface_list` gives the subnet for `arp_scan`, whose IPs feed `tcp_probe`. Calls run in parallel, so a `capture` with `save_as` alongside other tools records their traffic, ready for `pcap_stats`, `pcap_flows` and `decode`.

The raw tools take a packet as a JSON list of Scapy layers, outermost first, and `decode` returns the same form:

```json
[{"layer": "IP", "dst": "192.0.2.10"}, {"layer": "TCP", "dport": [22, 80, 443], "flags": "S"}]
```

Inputs are bounded so a call cannot run away: for example at most 1,000 ports or packets, scans of a /20 or smaller, and 300 seconds of waiting. Pcap names cannot point outside the captures directory.

### WiFi and Bluetooth

> [!NOTE]
> These tools are tested against recorded frames only and have not been verified on real hardware yet.

WiFi and Bluetooth adapters are rows in `iface_list` like any other interface, with `kind` `wifi` or `bluetooth`, and `iface_set` changes all of them: `up` for every kind (for a radio, power), `mode` and `channel` for WiFi.

- **WiFi** is receive-only. Find a `monitor_capable` row in `iface_list`, switch it with `iface_set` `mode: "monitor"` (this drops its WiFi connection), then `capture`, `wifi_scan` or `wifi_client_scan`, the scans with `channels`, e.g. `[1, 6, 11]`, to hop. If NetworkManager keeps resetting the adapter, run `nmcli device set wlan1 managed no`.
- **Bluetooth**: power an adapter with `iface_set` `up: true`, then `capture` or `ble_scan`. `capture` scans passively, and `ble_scan` does with `active: false`. The host's own Bluetooth service can interfere with a shared adapter.
- **rfkill**: `iface_list` shows whether each radio is `blocked` (`soft` or `hard`). `iface_set` clears a soft block when switching a radio on or to a new mode if the container has `/dev/rfkill` (Compose passes it; for `docker run` add `--device /dev/rfkill`). A hard block is a hardware switch or BIOS setting only you can undo, and stopping the host from re-blocking (airplane mode, NetworkManager) is up to you.

## Development

Requires Python 3.12+, [uv](https://docs.astral.sh/uv/) and libpcap. Running the tools on the host needs root, and the WiFi tools need `iw` and `ip`.

```sh
uv run pytest             # tests, no root needed
sudo uv run reapr         # stdio on the host
sudo uv run reapr --http  # HTTP on the host
```

Tools live in `src/reapr/`, one module per area. Add a tool only when a real task needs it and `send_recv` cannot express it, follow [docs/tools.md](docs/tools.md), and add a test.

test
