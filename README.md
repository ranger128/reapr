# reapr

[![CI](https://github.com/ranger128/reapr/actions/workflows/ci.yml/badge.svg)](https://github.com/ranger128/reapr/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![MCP](https://img.shields.io/badge/MCP-server-purple)

**Scapy as a toolbox for AI agents, served over the [Model Context Protocol](https://modelcontextprotocol.io).**

reapr wraps [Scapy](https://scapy.net) in 30 small, composable MCP tools. Each tool does one job, takes a few plain parameters and returns flat rows whose values feed straight into the next tool, so an agent can chain them into anything from a quick host scan to a full capture and analysis. When no simple tool fits, three raw tools let the agent build and send any packet Scapy can express.

> [!WARNING]
> reapr sends and captures real network traffic. Use it only on networks and hosts you own or are authorized to test.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Connecting an MCP client](#connecting-an-mcp-client)
- [Configuration](#configuration)
- [Remote access over Tailscale](#remote-access-over-tailscale)
- [Tools](#tools)
- [WiFi and Bluetooth setup](#wifi-and-bluetooth-setup)
- [Security](#security)
- [Development](#development)

## Features

- **Wired discovery.** ARP, ICMP, DHCP, mDNS and SSDP scans to see what is on the network.
- **Probes and queries.** Ping, TCP and UDP port probes, DNS lookups and traceroute.
- **Capture and analysis.** Record traffic to pcap, then summarize, list flows, filter, page through and decode single packets.
- **WiFi.** Passive access point and client discovery with a monitor-mode adapter, including channel hopping.
- **Bluetooth Low Energy.** Discover nearby BLE devices, with names, services and beacon data.
- **Raw packets.** Build, send, and send-and-receive arbitrary Scapy packets described as JSON.
- **Bounded by design.** Every input has a limit, so one tool call cannot run away.
- **Runs anywhere Docker does on Linux,** over stdio or streamable HTTP, optionally joined to your tailnet.

## Requirements

| To use | You need |
| --- | --- |
| Any tool | A **Linux** host with Docker. Host networking is required for Scapy to see the real interfaces, and on Docker Desktop for macOS or Windows the container only sees the Docker VM. |
| WiFi tools | A wireless adapter that supports **monitor mode**, ideally a spare USB adapter. |
| Bluetooth tools | A Bluetooth adapter the Linux host exposes as `hciN`, ideally a spare USB dongle. |
| Tailscale (optional) | A [Tailscale auth key](https://tailscale.com/kb/1085/auth-keys). |

## Quick start

```sh
git clone https://github.com/ranger128/reapr.git
cd reapr
docker build -t reapr .
```

Check that the image runs:

```sh
docker run --rm reapr --help
```

reapr can be served two ways:

- **stdio** (default): your MCP client starts the container itself for each session. Simplest for a single local client.
- **Streamable HTTP**: a long-running server that one or more clients connect to by URL. Start it with Docker Compose:

  ```sh
  docker compose up --build -d
  ```

  The server listens on `http://127.0.0.1:8000/mcp`. Pcaps are saved in `./captures`.

## Connecting an MCP client

### Claude Code

Over stdio:

```sh
claude mcp add reapr -- docker run -i --rm \
  --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/captures:/captures" reapr
```

Or, with the HTTP server running:

```sh
claude mcp add --transport http reapr http://127.0.0.1:8000/mcp
```

### Other clients

Most clients accept a JSON config like this one for stdio:

```json
{
  "mcpServers": {
    "reapr": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "--network", "host",
        "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
        "-v", "/absolute/path/to/captures:/captures",
        "reapr"
      ]
    }
  }
}
```

For HTTP, point the client at `http://127.0.0.1:8000/mcp`.

### What the Docker flags do

| Flag | Why |
| --- | --- |
| `--network host` | Lets Scapy see and use the host's real interfaces. |
| `--cap-add NET_RAW --cap-add NET_ADMIN` | Raw sockets, promiscuous capture, and changing WiFi and Bluetooth adapter state. No other privileges are needed. |
| `-v .../captures:/captures` | Where pcaps saved with `save_as` are written and where the pcap tools read from. |
| `-i` | Keeps stdin open for the stdio transport. |

### Try it

Once connected, ask your agent something like:

- "List my interfaces and find every host on my local subnet."
- "Which of those hosts have SSH or HTTP open?"
- "Capture 30 seconds of traffic to `home.pcap`, then show me the top talkers and flows."
- "What mDNS and UPnP devices are on this network?"

## Configuration

### Command line

| Option | Default | Description |
| --- | --- | --- |
| `--http` | off | Serve streamable HTTP instead of stdio. |
| `--host` | `127.0.0.1` | HTTP bind address. |
| `--port` | `8000` | HTTP port. |

With Docker, pass these after the image name, for example `docker run ... reapr --http --port 9000`. With Compose, edit `command` in [`compose.yaml`](compose.yaml).

### Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `REAPR_CAPTURES` | `/captures` in the image, `./captures` otherwise | Directory for saved pcaps. |
| `TS_AUTHKEY` | unset | Tailscale auth key. When unset, Tailscale never starts. |
| `TS_HOSTNAME` | `reapr` | The node's name on the tailnet. |

Compose reads `TS_AUTHKEY` and `TS_HOSTNAME` from a `.env` file. Start from [`.env.example`](.env.example).

## Remote access over Tailscale

Optional. To reach reapr from your other devices, put an auth key in `.env` and start it as usual:

```sh
cp .env.example .env   # then set TS_AUTHKEY=tskey-auth-...
docker compose up --build -d
```

The container joins your tailnet as `reapr` with whatever tags the key carries, and the server is reachable at `http://reapr:8000/mcp` from your other tailnet devices, or by the Tailscale IP printed in the logs (`docker compose logs reapr`).

- The server itself still listens only on loopback. Tailscale forwards the port, so it is reachable from the host and the tailnet but not from the LAN.
- Because the container uses host networking, the `tailscale0` interface appears on the host and the tools can use it, for example `ping` or `tcp_probe` against a tailnet peer.
- The node's identity lives in the `tailscale` volume, so restarts reuse the same node and the key is only needed for the first join. `docker compose down -v` forgets the node.
- If the host already runs Tailscale, reapr leaves it alone and does not start its own.
- For stdio, add `-e TS_AUTHKEY --device /dev/net/tun -v reapr-tailscale:/var/lib/tailscale` to the `docker run` arguments. Without `/dev/net/tun`, Tailscale falls back to userspace networking: the tailnet can still reach the container, but there is no `tailscale0` for the tools to send through.

## Tools

Tools are named `<noun>_<verb>`, and the verb tells you the result shape: `list` shows what this machine has, `scan` finds things, `probe` tests targets you name and `query` asks a service one question. The shared conventions are in [docs/tools.md](docs/tools.md), and each tool's description, which your MCP client shows the agent, is the reference for its parameters.

Most tools also take a `timeout`, and those that send or listen on the local link take an `iface`.

### Local interfaces

| Tool | Parameters | Returns |
| --- | --- | --- |
| `iface_list` | none | Local interfaces with MAC and IP addresses, and the IPv4 routes. |

### Discovery

| Tool | Parameters | Returns |
| --- | --- | --- |
| `arp_scan` | `network` | A row per live host on a directly connected subnet: `ip`, `mac`, `vendor`. |
| `ping_scan` | `network` | A row per host that answers ICMP: `ip`, `rtt_ms`, `ttl`. For subnets behind a router. |
| `dhcp_scan` | none | A row per DHCP server: `ip`, `mac`, `offered_ip`, `netmask`, `router`, `dns`, `domain`, `lease_seconds`. Never takes the lease. |
| `mdns_scan` | `service` | A row per mDNS service: `ip`, `name`, `service`, `host`, `port`, `info`. |
| `ssdp_scan` | `target` | A row per UPnP device or service: `ip`, `server`, `st`, `usn`, `location`. |

### Probes and queries

| Tool | Parameters | Returns |
| --- | --- | --- |
| `ping` | `host`, `count` | `alive`, plus a row per reply: `seq`, `ttl`, `rtt_ms`. |
| `tcp_probe` | `host`, `ports` | A row per port: `port`, `proto`, `state` (`open`, `closed` or `filtered`). |
| `udp_probe` | `host`, `ports` | A row per port: `port`, `proto`, `state` (`open`, `closed`, `filtered` or `open\|filtered`). |
| `dns_query` | `name`, `type`, `server` | `rcode`, plus a row per record: `name`, `type`, `ttl`, `data`. |
| `mdns_query` | `name`, `type` | The same rows as `dns_query` for `.local` names, each with the responder's `ip`. |
| `traceroute` | `host`, `max_hops`, `tcp_port` | `reached`, plus a row per hop: `ttl`, `ip`, `rtt_ms`. |

### Capture and pcap analysis

| Tool | Parameters | Returns |
| --- | --- | --- |
| `capture` | `seconds`, `count`, `filter`, `save_as` | A row per packet: `index`, `time`, `src`, `dst`, `proto`, `sport`, `dport`, `length`, `summary`. |
| `pcap_list` | none | A row per saved capture: `name`, `bytes`, `modified`. |
| `pcap_stats` | `pcap` | Packet and byte counts, time range, and rows per protocol and per busiest host. |
| `pcap_flows` | `pcap`, `offset`, `limit` | A row per conversation: `proto`, `src`, `sport`, `dst`, `dport`, `packets`, `bytes`, `start`, `end`. |
| `pcap_filter` | `pcap`, `filter`, `save_as` | Writes the packets matching a BPF filter to a new capture. |
| `pcap_read` | `pcap`, `offset`, `limit`, `filter` | The same packet rows as `capture`, read from a saved capture. |
| `decode` | `pcap` and `index`, or `hex` and `first_layer` | Every layer and field of one packet. |

### WiFi

| Tool | Parameters | Returns |
| --- | --- | --- |
| `wifi_list` | none | A row per wireless interface: `name`, `phy`, `mac`, `mode`, `channel`, `monitor_capable`. |
| `wifi_set_mode` | `iface`, `mode` | Switches the interface to `managed` or `monitor` mode. |
| `wifi_set_channel` | `iface`, `channel` | Tunes a monitor-mode interface to a channel. |
| `wifi_scan` | `iface` or `pcap`, `seconds`, `channels`, `save_as` | A row per access point: `ssid`, `bssid`, `channel`, `signal_dbm`, `encryption`. Receive-only. |
| `wifi_client_scan` | `iface` or `pcap`, `seconds`, `channels`, `bssid`, `save_as` | A row per client: `mac`, `vendor`, `bssid`, `probed_ssids`, `signal_dbm`, `frames`. Receive-only. |

### Bluetooth

| Tool | Parameters | Returns |
| --- | --- | --- |
| `bt_list` | none | A row per adapter: `adapter`, `address`, `powered`, `le_capable`. |
| `bt_set_power` | `adapter`, `on` | Switches an adapter on or off. |
| `ble_scan` | `adapter` or `pcap`, `seconds`, `active`, `save_as` | A row per BLE device: `address`, `address_type`, `name`, `signal_dbm`, `connectable`, `services`, `manufacturer`, `tx_power_dbm`, `beacon`, `adverts`. |

### Raw packets

| Tool | What it does |
| --- | --- |
| `craft` | Builds a packet and returns its summary, hex and fields without sending it. |
| `send` | Sends a packet at layer 3, or layer 2 with `layer2`, with a `count` and `interval`. |
| `send_recv` | Sends a packet and returns the answered and unanswered probes (Scapy `sr`/`srp`), as summaries unless `detail` is set. |

These take a packet as a JSON list of layers, outermost first. `layer` is any Scapy layer class name, and every other key is a field of that layer:

```json
[
  {"layer": "IP", "dst": "192.0.2.10"},
  {"layer": "TCP", "dport": [22, 80, 443], "flags": "S"}
]
```

- Field values follow Scapy's rules, so a list such as `"dport": [22, 80, 443]` expands into one packet per value.
- Binary values are strings prefixed with `hex:`, for example `{"layer": "Raw", "load": "hex:deadbeef"}`. Results use the same form, except that printable bytes come back as plain text.
- A field that holds packets takes a list of layer lists, for example `"qd": [[{"layer": "DNSQR", "qname": "example.com"}]]` on a `DNS` layer.
- `decode` returns this same form, so a decoded packet can be edited and sent again.
- Unknown layers and fields are rejected, and the error lists the layer's valid fields.

### Chaining tools

The outputs are designed to be inputs. `iface_list` gives the subnet for `arp_scan`, whose `ip` values feed `ping` and `tcp_probe`. A `capture` saved with `save_as` is explored with `pcap_stats`, `pcap_flows` and `pcap_read`, whose `index` values feed `decode`. Tool calls run in parallel, so calling `capture` alongside another tool records the traffic that tool causes.

### Limits

| Input | Limit |
| --- | --- |
| Ports per probe | 1,000 |
| `ping` count | 20 |
| `arp_scan` and `ping_scan` network | /20 or smaller (4,096 addresses) |
| Packets per `capture` | 1,000 |
| Packets a raw-tool packet may expand to | 1,000 |
| Timeouts and listening times | 300 seconds |
| Pcap names | Plain file names only. Files never leave the captures directory. |

## WiFi and Bluetooth setup

> [!NOTE]
> The WiFi and Bluetooth tools are tested against recorded frames only and have not yet been verified on real hardware. Reports from real adapters are welcome.

### WiFi

`wifi_scan` lists the access points around you, like the WiFi menu of an operating system. It only listens for the beacons and probe responses that access points broadcast and never transmits.

It needs an adapter that supports monitor mode. Many built-in laptop cards do not, while USB adapters with Atheros, MediaTek or Realtek monitor-capable chipsets usually do.

1. `wifi_list` shows each wireless interface, its mode and channel, and whether it is `monitor_capable`.
2. `wifi_set_mode` with `mode: "monitor"` switches the adapter over. This disconnects it from its WiFi network until you set it back to `managed`, so use a spare adapter rather than the one carrying your connection.
3. `wifi_scan` listens. A radio hears one channel at a time, so pass `channels` to hop: `[1, 6, 11]` covers 2.4 GHz, and 36, 40, 44, 48 and 149 to 165 are the common 5 GHz channels. Without `channels` it stays where `wifi_set_channel` last tuned it.
4. `wifi_client_scan` lists the phones, laptops and other clients it hears and which network each is on. Pass a `bssid` from `wifi_scan` to see one network's clients.

Both scans can keep everything they heard with `save_as`, and both accept `pcap` in place of `iface` to analyse a saved capture again.

`wifi_list` and `bt_list` show whether rfkill has `blocked` each radio. `wifi_set_mode` and `bt_set_power` clear a soft block when the container has `/dev/rfkill` (Compose passes it; for `docker run` add `--device /dev/rfkill`). A hard block is a physical switch, airplane-mode key or BIOS setting that only you can undo. If the host keeps re-blocking a radio, for example through airplane mode or NetworkManager's WiFi toggle, turn that off on the host.

If NetworkManager runs on the host it may switch the adapter back to managed, so tell it to leave the adapter alone:

```sh
nmcli device set wlan1 managed no
```

### Bluetooth

`ble_scan` lists the Bluetooth Low Energy devices around you, like the device list in a phone's Bluetooth settings.

1. `bt_list` shows each adapter and whether it is `powered`. `bt_set_power` switches one on.
2. `ble_scan` scans for a few seconds. By default it also asks each device for its scan response, which is where most device names are. Pass `active: false` to only listen and transmit nothing.
3. For the raw advertisements, pass `save_as` and read the capture with `pcap_read` and `decode`.

The tools talk to the adapter's controller, so they see advertisements but not other devices' connections. Phones and wearables rotate their random address every few minutes, so device counts are approximate. If the host's own Bluetooth service is using the same adapter its scanning can interfere, so a spare USB dongle works best.

## Security

- **The MCP server has no authentication.** Anyone who can reach its HTTP port can send packets from your host. Keep it on loopback (the default), and if you use Tailscale, restrict who can reach the node with your tailnet's access rules.
- The container runs with host networking and the `NET_RAW` and `NET_ADMIN` capabilities, which is what raw packet work needs. It is not privileged.
- File access is confined to the captures directory.
- reapr discovers, observes and decodes. On radios it does not connect, pair, deauthenticate or inject.

## Development

reapr is a small Python package managed with [uv](https://docs.astral.sh/uv/). You need Python 3.12 or later and libpcap (`libpcap0.8` on Debian and Ubuntu). Running the tools outside Docker needs root, and the WiFi tools need `iw` and `ip`.

```sh
uv run pytest             # run the tests (no root needed)
sudo uv run reapr         # serve over stdio on the host
sudo uv run reapr --http  # serve over HTTP on the host
```

CI runs the tests, builds the image and checks that the server starts in it.

### Project layout

```
src/reapr/app.py        MCP app and shared parameter types
src/reapr/server.py     entry point and command-line options
src/reapr/probes.py     iface_list, arp_scan, ping, tcp_probe, udp_probe, dns_query, traceroute
src/reapr/discover.py   ping_scan, dhcp_scan, mdns_scan, mdns_query, ssdp_scan
src/reapr/capture.py    capture, pcap_read
src/reapr/pcap.py       pcap_list, pcap_stats, pcap_flows, pcap_filter, decode
src/reapr/wifi.py       wifi_list, wifi_set_mode, wifi_set_channel, wifi_scan, wifi_client_scan
src/reapr/bluetooth.py  bt_list, bt_set_power, ble_scan
src/reapr/raw.py        craft, send, send_recv
docs/tools.md           conventions every tool follows
tests/                  unit tests
Dockerfile              container image
docker-entrypoint.sh    joins the tailnet when TS_AUTHKEY is set, then starts reapr
compose.yaml            streamable HTTP service
```

### Adding a tool

Keep the toolbox small: add a tool only when a real task needs one and the existing tools, including `send_recv`, cannot express it. Follow the naming, parameter and result conventions in [docs/tools.md](docs/tools.md), register it with `@mcp.tool` in the module for its domain, add a test, and list it in this README.
