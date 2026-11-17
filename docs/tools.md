# Tool conventions

The rules every reapr tool follows, so that an agent which has used one tool can guess the rest. The tools themselves are listed in the [README](../README.md), and each tool's docstring is the reference for its parameters and result.

## Names

`<noun>_<verb>`. The noun is the protocol or domain (`arp`, `tcp`, `dns`, `wifi`, `ble`, `pcap`), so a domain's tools sort together. Four tools keep the name everyone already knows: `ping`, `traceroute`, `capture` and `decode`. The three raw tools (`craft`, `send`, `send_recv`) stay bare because they belong to no domain.

## Verbs

A verb promises a result shape.

| Verb | Question it answers | Returns |
| --- | --- | --- |
| `list` | What does this machine have? | One row per local thing (interface, adapter, file). |
| `set` | Change one setting on a local adapter. | The adapter's new state. |
| `scan` | What is out there? | One row per thing **found**. Nothing found is an empty list. |
| `probe` | What is the state of the targets I name? | One row per target **asked**, each with a `state`. |
| `query` | What does this service answer to one question? | A status plus one row per answer record. |
| `capture`, `read`, `stats`, `flows`, `filter` | Record traffic, or look inside a saved pcap. | Packet rows or summaries. |
| `decode` | What exactly is in this one packet? | Every layer and field. |
| `upload` | Send a saved pcap to the configured destination. | Where it went, bytes sent and status. |
| `start`, `stop` | Begin or end a background job (`capture_start`, `capture_stop`). | The job's row: `id`, `state` and progress counters. |

Each scan says in its first sentence whether it transmits. `wifi_scan` and `wifi_client_scan` never do, and `ble_scan` does not with `active=false`.

## Shared parameters

| Parameter | Meaning |
| --- | --- |
| `host` | One IPv4 address or hostname. |
| `network` | An IPv4 CIDR no larger than a /20 (4,096 addresses). |
| `ports` | A list of port numbers. |
| `iface` | An interface name from `iface_list` or `wifi_list`. Optional where routing can choose. |
| `adapter` | A Bluetooth adapter name from `bt_list`, e.g. `hci0`. |
| `timeout` | Seconds to wait for replies after sending. |
| `seconds` | How long to listen. |
| `pcap` | A file name in the captures directory to read from. |
| `save_as` | A file name in the captures directory to write to. |
| `offset`, `limit` | Paging. |
| `detail` | Add hex and per-layer fields to packet rows. Off by default, to keep results small. |

The passive scans (`wifi_scan`, `wifi_client_scan`, `ble_scan`) take `save_as` to keep what they heard, and `pcap` to run on a saved capture instead of a live adapter. One listen can therefore be analysed many ways.

## Shared result fields

Every tool returns an object. Lists sit under a plural key named for their rows (`hosts`, `ports`, `packets`), next to a `count`, or a `total` when the list is paged. A field name means the same thing in every tool.

| Field | Meaning |
| --- | --- |
| `ip`, `mac`, `name`, `vendor` | A host. `vendor` comes from the MAC prefix when known. |
| `port`, `proto`, `state` | A port. `state` is `open`, `closed`, `filtered` or `open\|filtered`. |
| `rtt_ms`, `ttl` | Timing and hop count of a reply. |
| `bssid`, `ssid`, `channel`, `encryption` | A WiFi network. |
| `address`, `address_type` | A Bluetooth device. `address_type` is `public` or `random`. |
| `signal_dbm` | How strongly a WiFi or Bluetooth sender was heard. Closer to 0 is stronger. |
| `time`, `index`, `length`, `summary` | A packet. `time` is epoch seconds, and `index` is its position in a pcap. |
| `saved` | The pcap file name that was written, or null. |

Errors are plain messages that name the next tool to call, such as `wlan1 is not in monitor mode; switch it with wifi_set_mode first`.

## Packets as JSON

`craft`, `send` and `send_recv` take a packet as a list of layers, and `decode` returns the same form, so a decoded packet can be edited and sent again.

- Each layer is an object with a `layer` key (a Scapy class name) and that layer's fields.
- Bytes are text when they are printable, and otherwise a string prefixed with `hex:`.
- A field that holds packets is a list of layer lists: `"qd": [[{"layer": "DNSQR", "qname": "example.com"}]]`.
- Option pairs are two-item lists: `"options": [["message-type", "discover"], "end"]`.

## Scope

reapr discovers, observes and decodes. On radios it does not connect, pair, deauthenticate or inject, and it has no tool for a conversation over TCP, such as fetching the `location` URL that `ssdp_scan` returns. Use an ordinary HTTP or socket tool for that.

Protocols without a tool of their own (LLMNR, NBNS, NTP, SNMP, IPv6 neighbour discovery) can be reached with `send_recv`, or with `send` and a parallel `capture` when the replies come from addresses the packet did not name. Add a dedicated tool only when a real task needs one.
