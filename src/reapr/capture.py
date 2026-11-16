"""Capture tools: record live traffic and read or write pcap files."""

import os
from pathlib import Path
from typing import Annotated, Any

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import MAX_PACKETS, Count, Iface, PcapName, Seconds, mcp, on
from .raw import Layers, build, describe

CAPTURES = Path(os.environ.get("REAPR_CAPTURES", "captures"))

Detail = Annotated[bool, Field(description="Also return each packet's hex and per-layer fields")]


def pcap_path(name: str) -> Path:
    """Resolve a pcap name inside the captures directory, rejecting anything else."""
    if not name or name.startswith(".") or Path(name).name != name:
        raise ValueError("pcap name must be a plain file name, e.g. scan.pcap")
    CAPTURES.mkdir(parents=True, exist_ok=True)
    return CAPTURES / name


def row(pkt: Packet, index: int, detail: bool = False) -> dict[str, Any]:
    """One flat row per packet: position, addresses, protocol, ports, length and a summary line."""
    ip = pkt.getlayer(scapy.IP) or pkt.getlayer(scapy.IPv6)
    l4 = pkt.getlayer(scapy.TCP) or pkt.getlayer(scapy.UDP)
    proto = next((c.__name__.lower() for c in (scapy.TCP, scapy.UDP, scapy.ICMP, scapy.ARP) if pkt.haslayer(c)), None)
    out = {
        "index": index,
        "time": float(pkt.time),
        "src": ip.src if ip else getattr(pkt, "src", None),
        "dst": ip.dst if ip else getattr(pkt, "dst", None),
        "proto": proto,
        "sport": l4.sport if l4 else None,
        "dport": l4.dport if l4 else None,
        "length": len(pkt),
        "summary": pkt.summary(),
    }
    return {**out, **describe(pkt)} if detail else out


@mcp.tool
def capture(seconds: Seconds = 10, count: Count = 100, filter: Annotated[str | None, Field(description="BPF filter, e.g. 'tcp port 80' or 'host 192.0.2.1'")] = None, iface: Iface = None, save_as: Annotated[str | None, Field(description="Save the capture under this pcap file name")] = None, detail: Detail = False) -> dict[str, Any]:
    """Record live packets until `seconds` pass or `count` is reached. Receive-only: nothing is transmitted.

    Returns count, saved and one packet row per packet: index, time, src, dst, proto, sport, dport, length and summary.
    src and dst are IP addresses, or MAC addresses for non-IP frames. Read a saved capture again with pcap_read.
    """
    path = pcap_path(save_as) if save_as else None
    pkts = scapy.sniff(count=count, timeout=seconds, filter=filter, **on(iface))
    if path:
        scapy.wrpcap(str(path), pkts)
    return {"count": len(pkts), "saved": path.name if path else None, "packets": [row(p, i, detail) for i, p in enumerate(pkts)]}


@mcp.tool
def pcap_read(pcap: PcapName, offset: Annotated[int, Field(ge=0)] = 0, limit: Count = 50, detail: Detail = False) -> dict[str, Any]:
    """Read packets from a pcap in the captures directory, paged with `offset` and `limit`.

    Returns `total` and the same packet rows as capture. `index` is the packet's position in the file.
    """
    path = pcap_path(pcap)
    if not path.is_file():
        raise ValueError(f"no such pcap: {pcap}")
    pkts = scapy.rdpcap(str(path))
    return {"total": len(pkts), "packets": [row(p, offset + i, detail) for i, p in enumerate(pkts[offset : offset + limit])]}


@mcp.tool
def pcap_write(pcap: PcapName, packets: Annotated[list[Layers], Field(min_length=1, max_length=MAX_PACKETS)], append: bool = False) -> dict[str, Any]:
    """Advanced. Write custom packets to a pcap in the captures directory.

    Each packet is a layer list as used by craft. Start each one at Ether so the file's link type is correct.
    """
    path = pcap_path(pcap)
    scapy.wrpcap(str(path), [build(p) for p in packets], append=append)
    return {"saved": path.name, "written": len(packets)}
