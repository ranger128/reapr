# reapr

Scapy packet tools for AI agents, served over [MCP](https://modelcontextprotocol.io).

reapr runs [Scapy](https://scapy.net) in a Docker container and exposes it as two sets of tools. The simple tools each do one job, take a few plain parameters and return flat rows, so an agent can use them correctly on the first try and feed one tool's output into the next. The advanced tools accept arbitrary packets for anything the simple ones cannot express.

> Use reapr only on networks and hosts you own or are authorized to test.

## Tools

### Simple tools

| Tool | Parameters | Returns |
| --- | --- | --- |
| `iface_list` | none | Local interfaces with MAC and IP addresses, and the IPv4 routes. |
| `arp_scan` | `network` | A row per live host on the local subnet: `ip`, `mac`, `vendor`. |
| `ping_scan` | `network` | A row per host that answers ICMP: `ip`, `rtt_ms`, `ttl`. For subnets behind a router. |
| `ndp_scan` | none | A row per IPv6 host on the local link: `ip`, `mac`, `vendor`. |
| `dhcp_scan` | none | A row per DHCP server: `ip`, `mac`, `offered_ip`, `netmask`, `router`, `dns`, `domain`, `lease_seconds`. Never takes the lease. |
| `mdns_scan` | `service` | A row per mDNS service: `ip`, `name`, `service`, `host`, `port`, `info`. |
| `mdns_query` | `name`, `type` | The same answer rows as `dns_query`, for `.local` names, each with the responder's `ip`. |
| `ssdp_scan` | `target` | A row per UPnP device or service: `ip`, `server`, `st`, `usn`, `location`. |
| `ping` | `host`, `count` | `alive`, plus a row per reply: `seq`, `ttl`, `rtt_ms`. |
| `tcp_probe` | `host`, `ports` | A row per port: `port`, `proto`, `state` (`open`, `closed` or `filtered`). |
| `udp_probe` | `host`, `ports` | A row per port: `port`, `proto`, `state` (`open`, `closed`, `filtered` or `open\|filtered`). |
| `dns_query` | `name`, `type`, `server` | `rcode`, plus a row per record: `name`, `type`, `ttl`, `data`. |
| `traceroute` | `host`, `max_hops`, `tcp_port` | `reached`, plus a row per hop: `ttl`, `ip`, `rtt_ms`. |
| `wifi_list` | none | A row per wireless interface: `name`, `phy`, `mac`, `mode`, `channel`, `monitor_capable`. |
| `wifi_set_mode` | `iface`, `mode` | Switches the interface to `managed` or `monitor` mode. |
| `wifi_set_channel` | `iface`, `channel` | Tunes a monitor-mode interface to a channel. |
| `wifi_scan` | `iface` or `pcap`, `seconds`, `channels`, `save_as` | A row per nearby WiFi access point: `ssid`, `bssid`, `channel`, `signal_dbm`, `encryption`. Receive-only. |
| `wifi_client_scan` | `iface` or `pcap`, `seconds`, `channels`, `bssid`, `save_as` | A row per nearby WiFi client: `mac`, `vendor`, `bssid`, `probed_ssids`, `signal_dbm`, `frames`. Receive-only. |
| `bt_list` | none | A row per Bluetooth adapter: `adapter`, `address`, `powered`, `le_capable`. |
| `bt_set_power` | `adapter`, `on` | Switches an adapter on or off. |
| `ble_scan` | `adapter` or `pcap`, `seconds`, `active`, `save_as` | A row per nearby BLE device: `address`, `address_type`, `name`, `rssi_dbm`, `connectable`, `services`, `manufacturer`, `tx_power_dbm`, `beacon`, `adverts`. |
| `ble_capture` | `adapter`, `seconds`, `count`, `active`, `save_as` | A row per BLE advertisement: `index`, `time`, `address`, `address_type`, `type`, `rssi_dbm`, `data`. |
| `bt_scan` | `adapter`, `seconds` | A row per discoverable classic Bluetooth device: `address`, `name`, `device_class`, `rssi_dbm`. |
| `capture` | `seconds`, `count`, `filter`, `save_as` | A row per packet: `index`, `time`, `src`, `dst`, `proto`, `sport`, `dport`, `length`, `summary`. |
| `pcap_list` | none | A row per saved capture: `name`, `bytes`, `modified`. |
| `pcap_stats` | `pcap` | Packet and byte counts, time range, and rows per protocol and per busiest host. |
| `pcap_flows` | `pcap`, `offset`, `limit` | A row per conversation: `proto`, `src`, `sport`, `dst`, `dport`, `packets`, `bytes`, `start`, `end`. |
| `pcap_filter` | `pcap`, `filter`, `save_as` | Writes the packets matching a BPF filter to a new capture. |
| `pcap_read` | `pcap`, `offset`, `limit`, `filter` | The same packet rows as `capture`, read from a saved capture. |
| `decode` | `pcap` and `index`, or `hex` and `first_layer` | Every layer and field of one packet. |

Most tools also take a `timeout`, and the capture and ARP tools take an `iface`. Tools are named `<noun>_<verb>`, and the full design is in [docs/tools.md](docs/tools.md). The results chain: `iface_list` gives the subnet for `arp_scan`, its `ip` values feed `ping` and `tcp_probe`, and a `capture` saved with `save_as` is explored with `pcap_stats`, `pcap_flows` and `pcap_read`, whose `index` values feed `decode`.

### WiFi scanning

`wifi_scan` lists the access points around you, like the WiFi menu of an operating system. It only listens for the beacons and probe responses that access points broadcast and never transmits.

It needs a wireless adapter that supports monitor mode. Many built-in laptop cards do not; USB adapters with Atheros, MediaTek or Realtek monitor-capable chipsets usually do. The supporting tools do the setup:

1. `wifi_list` shows each wireless interface, its current mode and channel, and whether it is `monitor_capable`.
2. `wifi_set_mode` with `mode: "monitor"` switches the adapter over. This disconnects it from its WiFi network until you set it back to `managed`, so use a spare adapter rather than the one carrying your connection.
3. `wifi_scan` listens. A radio hears one channel at a time, so pass `channels` to hop: `[1, 6, 11]` covers 2.4 GHz, and 36, 40, 44, 48 and 149 to 165 are the common 5 GHz channels. Without `channels` it stays where `wifi_set_channel` last tuned it.
4. `wifi_client_scan` lists the phones, laptops and other clients it hears, and which network each is on. Pass a `bssid` from `wifi_scan` to see one network's clients.

Both scans can keep everything they heard with `save_as`, and both accept `pcap` in place of `iface` to analyse a saved capture again.

With `--network host` and `NET_ADMIN`, as in the commands below, the container sees and can configure the host's interfaces, so no extra passthrough flag is needed. If NetworkManager is running on the host it may switch the adapter back to managed; tell it to leave the adapter alone with `nmcli device set wlan1 managed no`. On Docker Desktop for macOS and Windows the container runs in a VM that cannot see the host's wireless card, so run reapr on a Linux machine, or in a Linux VM with a USB adapter attached to it.

### Bluetooth

`ble_scan` lists the Bluetooth Low Energy devices around you, like the device list in a phone's Bluetooth settings, and `bt_scan` does the same for classic Bluetooth devices that are set to discoverable.

1. `bt_list` shows each adapter and whether it is `powered`. `bt_set_power` switches one on.
2. `ble_scan` scans for a few seconds. By default it also asks each device for its scan response, which is where most device names are. Pass `active: false` to only listen and transmit nothing.
3. `ble_capture` returns every advertisement as it was heard, for when you want the raw payloads. `decode` reads a row's `data` with `first_layer: "EIR_Hdr"`.

The tools talk to the adapter's controller, so they see advertisements but not other devices' connections. Phones and wearables rotate their random address every few minutes, so device counts are approximate. The container needs nothing beyond `--network host`, `NET_RAW` and `NET_ADMIN`, but it must run on a Linux host. If the host's own Bluetooth service is using the same adapter, its scanning can interfere, so a spare USB dongle works best.

### Advanced tools

| Tool | What it does |
| --- | --- |
| `craft` | Builds a packet and returns its summary, hex and fields without sending it. |
| `send` | Sends a custom packet at layer 3 or layer 2, with a count and interval. |
| `send_recv` | Sends a custom packet and returns the answered and unanswered probes (Scapy `sr`/`srp`). |
| `pcap_write` | Writes custom packets to a pcap in the captures directory. |

These take a packet as a JSON list of layers, outermost first. `layer` is any Scapy layer class name, and every other key is a field of that layer.

```json
[
  {"layer": "IP", "dst": "192.0.2.10"},
  {"layer": "TCP", "dport": [22, 80, 443], "flags": "S"}
]
```

- Field values follow Scapy's rules, so a list such as `"dport": [22, 80, 443]` expands into one packet per value.
- Binary values are strings prefixed with `hex:`, for example `{"layer": "Raw", "load": "hex:deadbeef"}`. Results use the same form.
- Unknown layers and fields are rejected.

### Limits

Inputs are bounded so one tool call cannot run away. Probes take at most 1000 ports, `ping` sends at most 20 requests, `arp_scan` takes a /20 or smaller, `capture` records at most 1000 packets, `wifi_scan` listens for at most 120 seconds, a custom packet may expand to at most 1000 packets, and timeouts are at most 300 seconds. Pcap names must be plain file names, and files never leave the captures directory.

## Quick start

Build the image:

```sh
docker build -t reapr .
```

### stdio (default)

Point your MCP client at `docker run`. For Claude Code:

```sh
claude mcp add reapr -- docker run -i --rm \
  --network host --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/captures:/captures" reapr
```

Or in a JSON client config:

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

### Streamable HTTP

```sh
docker compose up --build
```

The server listens on `http://127.0.0.1:8000/mcp`. Change the bind address and port with `--host` and `--port`. There is no authentication, so keep it on loopback or a network you trust.

### Tailscale

Optional. Put a [Tailscale auth key](https://tailscale.com/kb/1085/auth-keys) in `.env` and start reapr as usual:

```sh
cp .env.example .env   # then set TS_AUTHKEY=tskey-auth-...
docker compose up --build
```

The container joins your tailnet as `reapr` (change it with `TS_HOSTNAME`) with whatever tags the key carries, and the MCP server is reachable from your other tailnet devices at `http://reapr:8000/mcp`, or by the Tailscale IP printed in the logs. There is no interface to pick and nothing to edit in `compose.yaml`. Without `TS_AUTHKEY`, Tailscale never starts.

- The server still listens only on loopback. Tailscale forwards the port, so it is reachable from the host and the tailnet but not from the LAN. It has no authentication of its own, so restrict who can reach it with your tailnet's access rules.
- Because the container uses host networking, the `tailscale0` interface appears on the host and reapr's tools can use it, for example `ping` or `tcp_probe` against a tailnet peer.
- The node's identity is kept in the `tailscale` volume, so restarts reuse the same node. The key is only needed for the first join. `docker compose down -v` forgets the node.
- If the host already runs Tailscale, reapr leaves it alone and does not start its own.
- For stdio, add `-e TS_AUTHKEY --device /dev/net/tun -v reapr-tailscale:/var/lib/tailscale` to the `docker run` arguments. Without `/dev/net/tun` Tailscale falls back to userspace networking: the tailnet can still reach the container, but there is no `tailscale0` for the tools to send through.

## How it runs

- **Host networking** lets Scapy see and use the host's real interfaces. This works on Linux. On Docker Desktop for macOS and Windows, "host" is the Docker VM, so the container will not see your LAN directly.
- **`NET_RAW` and `NET_ADMIN`** are the capabilities Scapy needs for raw sockets and promiscuous capture. The container needs no other privileges.
- **`./captures`** is mounted at `/captures`. Pcaps saved by `capture` and `pcap_write` appear there, and `pcap_read` reads from it.

## Development

The project is a small Python package managed with [uv](https://docs.astral.sh/uv/).

```
src/reapr/app.py       the MCP app and shared parameter types
src/reapr/probes.py    simple tools: iface_list, arp_scan, ping, tcp_probe, udp_probe, dns_query, traceroute
src/reapr/discover.py  ping_scan, ndp_scan, dhcp_scan, mdns_scan, mdns_query, ssdp_scan
src/reapr/bluetooth.py bt_list, bt_set_power, ble_scan, ble_capture, bt_scan
src/reapr/capture.py   capture, pcap_read, pcap_write
src/reapr/pcap.py      pcap_list, pcap_stats, pcap_flows, pcap_filter, decode
src/reapr/wifi.py      wifi_list, wifi_set_mode, wifi_set_channel, wifi_scan, wifi_client_scan
src/reapr/raw.py       advanced tools: craft, send, send_recv
src/reapr/server.py    entry point
tests/                 unit tests
Dockerfile             container image
docker-entrypoint.sh   joins the tailnet when TS_AUTHKEY is set, then starts reapr
compose.yaml           streamable HTTP service
```

```sh
uv run pytest             # tests (no root needed)
sudo uv run reapr         # run on the host over stdio
sudo uv run reapr --http  # run on the host over HTTP
```

Sending and sniffing outside Docker need root and libpcap, and the WiFi tools need `iw` and `ip`.
