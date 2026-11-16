# Tool design: verbs, names and shapes

Status: **proposal**. Nothing here is implemented beyond the tools that already exist. It defines a small verb vocabulary, a naming rule and shared result shapes, then applies them to everything reapr should cover with Scapy.

## Goals

- Many small tools, one job each, so an agent picks the right one from its name.
- Flat inputs and flat rows out, with the same field names everywhere, so one tool's output feeds the next.
- About 35 tools in total. Past roughly 40, tool choice gets worse.
- A few raw escape hatches for anything the small tools cannot express.

## Naming rule

`<noun>_<verb>`. The noun is the protocol or domain (`arp`, `tcp`, `dns`, `wifi`, `ble`, `pcap`), and the verb is one of the eight below. Putting the noun first groups a domain's tools together in any sorted list.

Four tools keep the name everyone already knows instead of following the rule: `ping`, `traceroute`, `capture` and `decode`. The three raw tools (`craft`, `send`, `send_recv`) also stay bare, which marks them as not belonging to any domain.

## Verbs

A verb promises a result shape, so an agent that has used one `scan` knows how to read every `scan`.

| Verb | Question it answers | Returns | Sends packets? |
| --- | --- | --- | --- |
| `list` | What does this machine have? | One row per local thing (interface, adapter, file). | No |
| `set` | Change one setting on a local adapter. | The adapter's new state. | No |
| `scan` | What is out there? | One row per thing **found**. Nothing found is an empty list. | Depends on the tool, and each one says so in its first sentence |
| `probe` | What is the state of the targets I name? | One row per target **asked**, each with a `state`. | Yes |
| `query` | What does this service answer to one question? | Status plus one row per answer record. | Yes |
| `capture` | Record raw traffic for a while. | Packet rows, and optionally a pcap. | No |
| `read` / `stats` / `flows` / `filter` | Look inside a saved pcap. | Packet rows or summaries. | No |
| `decode` | What exactly is in this one packet? | Every layer and field. | No |

The difference between `scan` and `probe` is the one that matters most: `scan` takes a range and returns only what answered, `probe` takes named targets and returns a row for every one of them, including the ones that stayed silent.

## Shared inputs

| Parameter | Meaning | Used by |
| --- | --- | --- |
| `host` | One IPv4 address or hostname. | probe, query |
| `network` | CIDR, /20 or smaller. | scan |
| `ports` | List of port numbers. | probe |
| `iface` | Network interface name from `iface_list` or `wifi_list`. Optional where routing can choose. | most |
| `adapter` | Bluetooth adapter name from `bt_list`, e.g. `hci0`. | bt, ble |
| `timeout` | Seconds to wait for replies after sending. | scan (active), probe, query |
| `seconds` | How long to listen. | scan (passive), capture |
| `pcap` | File name in the captures directory to read from. | pcap tools, `decode`, passive scans |
| `save_as` | File name in the captures directory to write to. | capture, passive scans, `pcap_filter` |
| `offset`, `limit` | Paging. | anything that can return many rows |
| `detail` | Add hex and per-layer fields to packet rows. | capture, `pcap_read` |

Two rules make the passive tools compose with the pcap tools:

1. **Every passive scan can also save what it heard** with `save_as`.
2. **Every passive scan can run on a saved pcap instead of a live adapter** by passing `pcap`. `wifi_scan(pcap="office.pcap")` returns the same rows as a live scan, so a capture made once can be analysed many ways, and the parsers can be tested without a radio.

## Shared result shapes

Every tool returns an object. Lists sit under a plural key named for what the rows are (`hosts`, `ports`, `packets`), next to a `count` or `total`. A field name means the same thing in every tool:

| Field | Meaning |
| --- | --- |
| `ip`, `mac`, `name`, `vendor` | A host. `vendor` comes from the MAC prefix when known. |
| `port`, `proto`, `state` | A port. `state` is `open`, `closed`, `filtered` or `open\|filtered`. |
| `rtt_ms`, `ttl` | Timing and hop count of a reply. |
| `iface`, `adapter` | The local interface or Bluetooth adapter used. |
| `bssid`, `ssid`, `channel`, `signal_dbm`, `encryption` | A WiFi network. |
| `address`, `address_type`, `rssi_dbm` | A Bluetooth device. `address_type` is `public` or `random`. |
| `time`, `index`, `length`, `summary` | A packet. `time` is epoch seconds, `index` is its position in a pcap. |
| `saved` | The pcap file name that was written, or null. |

The row types that tools share:

```jsonc
// host row: arp_scan, ndp_scan, ping_scan
{"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:ff", "vendor": "Raspberry Pi", "rtt_ms": 1.2}

// port row: tcp_probe, udp_probe
{"port": 443, "proto": "tcp", "state": "open"}

// packet row: capture, pcap_read, ble_capture
{"index": 0, "time": 1763266246.1, "src": "192.168.1.20", "dst": "1.1.1.1", "proto": "udp",
 "sport": 51000, "dport": 53, "length": 74, "summary": "Ether / IP / UDP / DNS Qry ..."}

// service row: mdns_scan, ssdp_scan
{"ip": "192.168.1.30", "name": "Living Room._airplay._tcp.local", "service": "_airplay._tcp",
 "port": 7000, "info": {"model": "AppleTV6,2"}}
```

Errors are plain messages that name the next tool to call, as today (`wlan1 is not in monitor mode; switch it with wifi_set_mode first`).

## The tool list

34 tools. **New** marks tools that do not exist yet, and **renamed** marks existing ones whose name changes to fit the rule.

### Local adapters

| Tool | Signature | Returns |
| --- | --- | --- |
| `iface_list` (renamed from `interfaces`) | `()` | `default`, `interfaces[]`: `name, mac, ipv4, ipv6`, and `routes[]`. |
| `wifi_list` (renamed from `wifi_interfaces`) | `()` | `interfaces[]`: `name, phy, mac, mode, channel, monitor_capable`. |
| `wifi_set_mode` (renamed from `set_wifi_mode`) | `(iface, mode: managed\|monitor)` | `iface, mode`. |
| `wifi_set_channel` (renamed from `set_wifi_channel`) | `(iface, channel)` | `iface, channel`. |
| `bt_list` **new** | `()` | `adapters[]`: `adapter, address, powered, le_capable, bt_version, manufacturer`. |
| `bt_set_power` **new** | `(adapter, on: bool)` | `adapter, powered`. |

### Scan: find things

| Tool | Signature | Returns | Sends? |
| --- | --- | --- | --- |
| `arp_scan` | `(network, timeout=2, iface?)` | `hosts[]`: `ip, mac, vendor`. | Yes |
| `ndp_scan` **new** | `(iface, timeout=2)` | `hosts[]`: `ip` (IPv6), `mac, vendor`. Pings the all-nodes address, the IPv6 counterpart of `arp_scan`. | Yes |
| `ping_scan` **new** | `(network, timeout=2)` | `hosts[]`: `ip, rtt_ms, ttl`. For routed subnets where ARP cannot reach. | Yes |
| `dhcp_scan` **new** | `(iface, timeout=5)` | `servers[]`: `ip, mac, offered_ip, netmask, router, dns, domain, lease_seconds`. Sends one DISCOVER and never takes the lease. Two rows means two DHCP servers on the segment. | Yes |
| `mdns_scan` **new** | `(service?, timeout=3, iface?)` | `services[]`: service rows. Without `service` it first asks which service types exist, then browses each. | Yes |
| `ssdp_scan` **new** | `(target="ssdp:all", timeout=3, iface?)` | `devices[]`: `ip, server, st, usn, location`. Finds UPnP devices such as routers, TVs and printers. | Yes |
| `wifi_scan` | `(iface? \| pcap?, seconds=10, channels?, save_as?)` | `access_points[]`: `ssid, bssid, channel, signal_dbm, encryption`. New `channels` list makes it hop instead of needing a call per channel. | No |
| `wifi_client_scan` **new** | `(iface? \| pcap?, seconds=30, channels?, bssid?, save_as?)` | `clients[]`: `mac, vendor, bssid` (the network it is on, or null), `probed_ssids[], signal_dbm, frames`. | No |
| `ble_scan` **new** | `(adapter? \| pcap?, seconds=10, active=false, save_as?)` | `devices[]`: `address, address_type, name, rssi_dbm, connectable, services[], manufacturer, tx_power_dbm, beacon, adverts`. | Only with `active` |
| `bt_scan` **new** | `(adapter, seconds=10)` | `devices[]`: `address, name, device_class, rssi_dbm`. Classic Bluetooth inquiry, which finds only devices set to discoverable. | Yes |

### Probe: test named targets

| Tool | Signature | Returns |
| --- | --- | --- |
| `ping` | `(host, count=3, timeout=2)` | `ip, alive, sent, received, replies[]`: `seq, ttl, rtt_ms`. |
| `tcp_probe` | `(host, ports, timeout=2)` | `ip, ports[]`: port rows. |
| `udp_probe` | `(host, ports, timeout=2)` | `ip, ports[]`: port rows. |
| `traceroute` | `(host, max_hops=30, tcp_port?, timeout=2)` | `ip, reached, hops[]`: `ttl, ip, rtt_ms`. |

### Query: ask a service

| Tool | Signature | Returns |
| --- | --- | --- |
| `dns_query` | `(name, type="A", server="1.1.1.1", timeout=2)` | `server, rcode, answers[]`: `name, type, ttl, data`. |
| `mdns_query` **new** | `(name, type="A", timeout=2, iface?)` | Same shape as `dns_query`, for `.local` names. `answers[]` gains `ip`, the responder. |

### Capture

| Tool | Signature | Returns |
| --- | --- | --- |
| `capture` (renamed from `sniff`) | `(seconds=10, count=100, filter?, iface?, save_as?, detail=false)` | `count, saved, packets[]`. On a monitor-mode interface the rows are 802.11 frames and gain `channel` and `signal_dbm`, with `src`/`dst` as MACs. |
| `ble_capture` **new** | `(adapter, seconds=10, count=100, active=false, save_as?, detail=false)` | `count, saved, packets[]`: one row per advertisement heard, undeduplicated, with `address, rssi_dbm, type, data` (hex). |

### Pcap analysis

| Tool | Signature | Returns |
| --- | --- | --- |
| `pcap_list` **new** | `()` | `pcaps[]`: `name, bytes, modified`. |
| `pcap_read` (renamed from `read_pcap`) | `(pcap, offset=0, limit=50, filter?, detail=false)` | `total, packets[]`. New `filter` takes BPF, e.g. `udp port 53`. |
| `pcap_stats` **new** | `(pcap)` | `packets, bytes, start, end, link_type, protocols[]`: `proto, packets, bytes`, and `talkers[]`: `ip, packets, bytes`. The first call to make on an unknown capture. |
| `pcap_flows` **new** | `(pcap, offset=0, limit=50)` | `total, flows[]`: `proto, src, sport, dst, dport, packets, bytes, start, end`. |
| `pcap_filter` **new** | `(pcap, filter, save_as)` | `saved, matched`. Writes the matching packets to a new pcap so the other tools can work on the subset. |
| `decode` **new** | `(pcap + index)` or `(hex, first_layer="Ether")` | `summary, hex, layers[]`. Full fields for one packet. `first_layer` accepts any Scapy layer, so it also decodes a WiFi frame (`RadioTap`) or a BLE advertisement payload (`EIR_Hdr`). |

### Raw escape hatches

| Tool | Signature | Notes |
| --- | --- | --- |
| `craft` | `(layers)` | Build and show a packet without sending. |
| `send` | `(layers, layer2=false, count=1, interval=0, iface?)` | Send and do not wait. |
| `send_recv` | `(layers, layer2=false, timeout=2, retry=0, multi=false, iface?)` | Send and collect replies. |
| `pcap_write` (renamed from `write_pcap`) | `(pcap, packets, append=false)` | Write crafted packets to a file. |

### How they chain

```
iface_list  ->  arp_scan(network)  ->  tcp_probe(host=ip, ports)        find hosts, then their services
dhcp_scan(iface)  ->  dns_query(name, server=dns)                        check what the network hands out
mdns_scan  +  ssdp_scan  ->  tcp_probe(host=ip, ports=[port])            inventory smart devices
capture(save_as)  ->  pcap_stats  ->  pcap_flows  ->  pcap_filter  ->  pcap_read  ->  decode(pcap, index)
wifi_list  ->  wifi_set_mode(monitor)  ->  wifi_scan(channels)  ->  wifi_client_scan(bssid)  ->  wifi_set_mode(managed)
bt_list  ->  ble_scan(save_as)  ->  ble_scan(pcap)  /  decode(pcap, index)
```

## Bluetooth

### What Scapy can do

Scapy speaks **HCI**, the command protocol between the operating system and the Bluetooth controller chip. It opens the adapter with a raw socket, sends commands and reads events. That gives reapr:

- **Adapter listing** (`bt_list`). Adapters come from `/sys/class/bluetooth`, and the address, version and LE support from HCI read commands.
- **BLE advertisement discovery** (`ble_scan`, `ble_capture`). The controller is told to scan and it reports each advertisement with address, RSSI and payload. Passive scanning only listens. Active scanning also sends a scan request to each advertiser, which is what a phone does when it lists nearby devices, and it returns the extra scan-response data (often the full name). Both legacy and Bluetooth 5 extended advertising are supported in Scapy 2.8.
- **Advertisement decoding**. Scapy parses every standard advertising field (flags, names, service UUIDs, service data, manufacturer data, TX power, appearance) and ships decoders for iBeacon, Eddystone, AltBeacon and Exposure Notification. `ble_scan` fills its `beacon` field from those.
- **Classic discovery** (`bt_scan`). A standard inquiry, returning address, device class, RSSI and name.
- **Decoding sniffer captures**. Scapy has the BLE link-layer dissectors, so pcaps recorded by a dedicated sniffer (nRF Sniffer, Ubertooth, Sniffle) can be read with the pcap tools and `ble_scan(pcap=...)`.

### What it cannot do

- **It sees only what the controller reports, not the air.** An ordinary adapter will not show other devices' connections or data. Following a connection needs a dedicated sniffer, and reapr could then only read its pcaps.
- **No channel control.** The controller hops the three advertising channels itself, so there is no BLE counterpart to `wifi_set_channel`.
- **Device counts are approximate.** Phones and wearables rotate random addresses every few minutes, and these cannot be linked without the device's key.
- **Classic inquiry finds only discoverable devices**, which most are not unless their pairing screen is open.
- **RSSI is the controller's own estimate** and is not comparable between adapters.
- **Linux only.** Scapy's Bluetooth sockets are Linux `AF_BLUETOOTH` sockets.

### Out of scope on purpose

Connecting to devices, reading GATT, pairing, and transmitting advertisements. Scapy has the packet layers for these but no connection state machine, so they would be fragile, and they go beyond the discovery, passive observation, decoding and adapter configuration this design covers for radios. The same line applies to WiFi: no deauthentication, injection or access-point tools.

### Docker needs

- `--network host`, which the container already uses. HCI sockets are reachable only from the host network namespace.
- `NET_RAW` and `NET_ADMIN`, which it already has. `NET_RAW` opens the HCI socket and `NET_ADMIN` powers an adapter on or off.
- No new packages. Scapy talks to the kernel directly, so BlueZ tools are not needed in the image.
- The adapter must be powered on. If the host runs `bluetoothd` it already is, and reapr shares the adapter with it. While both use it, the host's own scanning can start or stop scanning underneath a `ble_scan`. The clean setup is a spare USB Bluetooth dongle that the host leaves alone.
- Docker Desktop on macOS and Windows cannot reach the host's Bluetooth at all, as with WiFi monitor mode. Bluetooth tools need a Linux host.

To verify on real hardware before building: that the `python:3.13-slim` image's Python has Bluetooth socket support, and that Docker's default seccomp profile allows `AF_BLUETOOTH` without extra flags.

## Left for later

These fit the vocabulary and Scapy supports them, but they would push the list past 40. Add one only when a real task needs it.

| Tool | What it would do |
| --- | --- |
| `ra_scan` | IPv6 routers on the link, with their prefixes and flags. |
| `lldp_scan` | Passive. Switches and phones announcing themselves with LLDP or CDP. |
| `llmnr_query`, `nbns_query` | Windows name resolution. |
| `ntp_query`, `snmp_query` | One question to an NTP or SNMP service. |

Until then `send_recv` covers them.

## Migration

Seven renames: `interfaces`, `sniff`, `read_pcap`, `write_pcap`, and from PR 4 `wifi_interfaces`, `set_wifi_mode` and `set_wifi_channel`. `arp_scan`, `tcp_probe` and `udp_probe` change from a bare list to an object with a named list. Old names would be dropped outright, since a second name for the same tool is exactly the clutter this design removes.

Suggested build order, one PR each:

1. Renames and result shapes for the existing tools.
2. Pcap tools: `pcap_list`, `pcap_stats`, `pcap_flows`, `pcap_filter`, `decode`.
3. Wired discovery: `ping_scan`, `ndp_scan`, `dhcp_scan`, `mdns_scan`, `mdns_query`, `ssdp_scan`.
4. WiFi: `channels` and `pcap` on `wifi_scan`, then `wifi_client_scan`.
5. Bluetooth: `bt_list`, `bt_set_power`, `ble_scan`, `ble_capture`, `bt_scan`.

## Open questions

1. **Renames.** Is breaking the seven existing names acceptable? Recommended: yes, now, while the tool list is small.
2. **`sniff` or `capture`.** `capture` matches the verb table, but `sniff` is the word Scapy users know. Recommended: `capture`.
3. **Raw tools on radios.** `send` on a monitor-mode interface could transmit 802.11 frames, which the WiFi scope above excludes. Recommended: `send` and `send_recv` refuse monitor-mode interfaces.
4. **`ble_scan` default.** Passive hears less (often no device name) but transmits nothing. Recommended: passive by default, `active=true` to opt in.
