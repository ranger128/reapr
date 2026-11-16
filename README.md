# reapr

Scapy packet tools for AI agents, served over [MCP](https://modelcontextprotocol.io).

reapr runs [Scapy](https://scapy.net) in a Docker container and exposes a small set of composable tools: craft a packet, send it, wait for replies, sniff, and read or write pcaps. There are no ready-made port scanners or traceroutes. An agent builds those itself from the primitives, the same way you would in a Scapy shell.

> Use reapr only on networks and hosts you own or are authorized to test.

## Tools

| Tool | What it does |
| --- | --- |
| `interfaces` | Lists interfaces with their MAC and IP addresses, plus the IPv4 routing table. |
| `craft` | Builds a packet and returns its summary, hex and fields without sending it. |
| `send` | Sends a packet at layer 3 or layer 2, with a count and interval. Does not wait for replies. |
| `send_recv` | Sends a packet and returns the answered and unanswered probes (Scapy `sr`/`srp`). |
| `sniff` | Captures packets with a BPF filter, count and timeout. Can save the capture as a pcap. |
| `read_pcap` | Reads packets from a pcap in the captures directory. |
| `write_pcap` | Writes crafted packets to a pcap in the captures directory. |
| `arp_scan` | Finds live hosts on the local segment with ARP. |

### Packet format

A packet is a JSON list of layers, outermost first. `layer` is any Scapy layer class name, and every other key is a field of that layer.

```json
[
  {"layer": "IP", "dst": "192.0.2.10"},
  {"layer": "TCP", "dport": [22, 80, 443], "flags": "S"}
]
```

- Field values follow Scapy's rules, so a list such as `"dport": [22, 80, 443]` expands into one packet per value.
- Binary values are strings prefixed with `hex:`, for example `{"layer": "Raw", "load": "hex:deadbeef"}`. Results use the same form.
- Unknown layers and fields are rejected.

The example above passed to `send_recv` is a three-port SYN scan. Raising `ttl` on successive `send_recv` calls is a traceroute.

### Limits

Inputs are bounded so one tool call cannot run away. A packet spec may expand to at most 1000 packets, `send` repeats it at most 1000 times, `sniff` captures at most 1000 packets, timeouts are at most 300 seconds, and `arp_scan` takes a /20 or smaller. Pcap names must be plain file names, and files never leave the captures directory.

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

## How it runs

- **Host networking** lets Scapy see and use the host's real interfaces. This works on Linux. On Docker Desktop for macOS and Windows, "host" is the Docker VM, so the container will not see your LAN directly.
- **`NET_RAW` and `NET_ADMIN`** are the capabilities Scapy needs for raw sockets and promiscuous capture. The container needs no other privileges.
- **`./captures`** is mounted at `/captures`. Pcaps saved by `sniff` and `write_pcap` appear there, and `read_pcap` reads from it.

## Development

The project is a small Python package managed with [uv](https://docs.astral.sh/uv/).

```
src/reapr/server.py    the MCP server and all eight tools
tests/                 unit tests
Dockerfile             container image
compose.yaml           streamable HTTP service
```

```sh
uv run pytest             # tests (no root needed)
sudo uv run reapr         # run on the host over stdio
sudo uv run reapr --http  # run on the host over HTTP
```

Sending and sniffing outside Docker need root and libpcap.
