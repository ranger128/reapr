"""reapr: Scapy packet tools for agents, served over MCP."""

import argparse
import ipaddress
import os
from itertools import islice
from pathlib import Path
from typing import Annotated, Any

import scapy.all as scapy
from fastmcp import FastMCP
from pydantic import Field
from scapy.packet import NoPayload, Packet
from scapy.utils import ltoa

CAPTURES = Path(os.environ.get("REAPR_CAPTURES", "captures"))
MAX_PACKETS = 1000

mcp = FastMCP(
    "reapr",
    instructions=(
        "Low-level packet tools built on Scapy. A packet is a JSON list of layers, "
        'outermost first, e.g. [{"layer": "IP", "dst": "192.0.2.1"}, '
        '{"layer": "TCP", "dport": 80, "flags": "S"}]. "layer" is any Scapy layer '
        "class name; every other key is a field of that layer. Binary values are "
        'strings prefixed with "hex:", e.g. {"layer": "Raw", "load": "hex:deadbeef"}. '
        "Compose these tools to build scans, traceroutes and other probes."
    ),
)

Layers = Annotated[list[dict[str, Any]], Field(min_length=1, description="Packet as a list of layers, outermost first")]
Iface = Annotated[str | None, Field(description="Interface name; defaults to Scapy's routing choice")]
Count = Annotated[int, Field(ge=1, le=MAX_PACKETS)]
Timeout = Annotated[float, Field(gt=0, le=300, description="Seconds")]
PcapName = Annotated[str, Field(description="File name inside the captures directory, e.g. scan.pcap")]


def _decode(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("hex:"):
        return bytes.fromhex(value[4:])
    if isinstance(value, list):
        return [_decode(v) for v in value]
    return value


def _encode(value: Any) -> Any:
    if isinstance(value, bytes):
        return "hex:" + value.hex()
    if isinstance(value, (list, tuple)):
        return [_encode(v) for v in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def build(layers: list[dict[str, Any]]) -> Packet:
    """Turn a JSON layer list into a Scapy packet."""
    pkt = None
    for spec in layers:
        fields = dict(spec)
        name = fields.pop("layer", None)
        cls = getattr(scapy, name, None) if isinstance(name, str) else None
        if not (isinstance(cls, type) and issubclass(cls, Packet)):
            raise ValueError(f"unknown Scapy layer: {name!r}")
        try:
            layer = cls(**{k: _decode(v) for k, v in fields.items()})
        except AttributeError as e:
            raise ValueError(f"{name} has no field {e}") from None
        pkt = layer if pkt is None else pkt / layer
    # Lists and CIDR targets expand into many packets; keep one call bounded.
    if len(list(islice(pkt, MAX_PACKETS + 1))) > MAX_PACKETS:
        raise ValueError(f"packet spec expands to more than {MAX_PACKETS} packets")
    return pkt


def describe(pkt: Packet, detail: bool = True) -> dict[str, Any]:
    """Render a packet as JSON: summary, and with detail its hex and per-layer fields."""
    out: dict[str, Any] = {"summary": pkt.summary(), "time": float(pkt.time)}
    if detail:
        out["hex"] = bytes(pkt).hex()
        out["layers"] = []
        layer = pkt
        while not isinstance(layer, NoPayload):
            fields = {f.name: _encode(layer.getfieldval(f.name)) for f in layer.fields_desc}
            out["layers"].append({"layer": type(layer).__name__, **fields})
            layer = layer.payload
    return out


def _on(iface: str | None) -> dict[str, str]:
    # Scapy treats an explicit iface=None differently from an omitted one.
    return {"iface": iface} if iface else {}


def pcap_path(name: str) -> Path:
    """Resolve a pcap name inside the captures directory, rejecting anything else."""
    if not name or name.startswith(".") or Path(name).name != name:
        raise ValueError("pcap name must be a plain file name, e.g. scan.pcap")
    CAPTURES.mkdir(parents=True, exist_ok=True)
    return CAPTURES / name


@mcp.tool
def interfaces() -> dict[str, Any]:
    """List network interfaces with their MAC and IP addresses, plus the IPv4 routing table."""
    return {
        "default": str(scapy.conf.iface),
        "interfaces": [
            {"name": i.name, "mac": i.mac, "ipv4": i.ips[4], "ipv6": i.ips[6]}
            for i in scapy.conf.ifaces.values()
        ],
        "routes": [
            {"network": ltoa(net), "netmask": ltoa(mask), "gateway": gw, "iface": iface, "source": src, "metric": metric}
            for net, mask, gw, iface, src, metric in scapy.conf.route.routes
        ],
    }


@mcp.tool
def craft(layers: Layers) -> dict[str, Any]:
    """Build a packet without sending it. Returns its summary, hex and fields as they would appear on the wire (checksums and lengths filled in)."""
    pkt = build(layers)
    return describe(type(pkt)(bytes(pkt)))


@mcp.tool
def send(layers: Layers, layer2: bool = False, count: Count = 1, interval: Annotated[float, Field(ge=0, le=60)] = 0, iface: Iface = None) -> dict[str, Any]:
    """Send a packet without waiting for replies. With layer2 the packet must start at the link layer (e.g. Ether); otherwise it starts at IP and Scapy routes it."""
    pkt = build(layers)
    (scapy.sendp if layer2 else scapy.send)(pkt, count=count, inter=interval, verbose=False, **_on(iface))
    return {"sent": count, "summary": pkt.summary()}


@mcp.tool
def send_recv(layers: Layers, layer2: bool = False, timeout: Timeout = 2, retry: Annotated[int, Field(ge=0, le=5)] = 0, multi: bool = False, iface: Iface = None) -> dict[str, Any]:
    """Send a packet and collect replies (Scapy sr/srp). Field values may be lists or ranges Scapy expands into several packets, e.g. "dport": [22, 80, 443]. Set multi to accept several replies per packet."""
    pkt = build(layers)
    ans, unans = (scapy.srp if layer2 else scapy.sr)(pkt, timeout=timeout, retry=retry, multi=multi, verbose=False, **_on(iface))
    return {
        "answered": [{"sent": describe(s), "received": describe(r)} for s, r in ans],
        "unanswered": [describe(p, detail=False) for p in unans],
    }


@mcp.tool
def sniff(count: Count = 10, timeout: Timeout = 10, filter: Annotated[str | None, Field(description="BPF filter, e.g. 'tcp port 80'")] = None, iface: Iface = None, save_as: Annotated[str | None, Field(description="Optional pcap file name to save the capture under")] = None, detail: bool = False) -> dict[str, Any]:
    """Capture packets until count is reached or timeout expires. Returns summaries; set detail for hex and fields, or save_as to keep a pcap."""
    path = pcap_path(save_as) if save_as else None
    pkts = scapy.sniff(count=count, timeout=timeout, filter=filter, **_on(iface))
    if path:
        scapy.wrpcap(str(path), pkts)
    return {"count": len(pkts), "saved": path.name if path else None, "packets": [describe(p, detail) for p in pkts]}


@mcp.tool
def read_pcap(name: PcapName, offset: Annotated[int, Field(ge=0)] = 0, limit: Count = 50, detail: bool = False) -> dict[str, Any]:
    """Read packets from a pcap in the captures directory, paged with offset and limit."""
    path = pcap_path(name)
    if not path.is_file():
        raise ValueError(f"no such pcap: {name}")
    pkts = scapy.rdpcap(str(path))
    return {"total": len(pkts), "packets": [describe(p, detail) for p in pkts[offset : offset + limit]]}


@mcp.tool
def write_pcap(name: PcapName, packets: Annotated[list[Layers], Field(min_length=1, max_length=MAX_PACKETS)], append: bool = False) -> dict[str, Any]:
    """Write crafted packets to a pcap in the captures directory. Start each packet at Ether so the file's link type is correct."""
    path = pcap_path(name)
    scapy.wrpcap(str(path), [build(p) for p in packets], append=append)
    return {"saved": path.name, "written": len(packets)}


@mcp.tool
def arp_scan(network: Annotated[str, Field(description="Target IP or CIDR on the local segment, e.g. 192.168.1.0/24")], timeout: Timeout = 2, iface: Iface = None) -> list[dict[str, str]]:
    """Discover live hosts on the local network segment with ARP requests."""
    if ipaddress.ip_network(network, strict=False).num_addresses > MAX_PACKETS * 4:
        raise ValueError("network too large; scan a /20 or smaller")
    ans, _ = scapy.arping(network, timeout=timeout, verbose=False, **_on(iface))
    return [{"ip": r.psrc, "mac": r.hwsrc} for _, r in ans]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address (default: %(default)s)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (default: %(default)s)")
    args = parser.parse_args()
    if args.http:
        mcp.run(transport="http", host=args.host, port=args.port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
