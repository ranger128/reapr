"""Pcap analysis tools: list captures, summarise them, group flows, filter, decode and upload."""

import os
import urllib.error
import urllib.request
from typing import Annotated, Any
from urllib.parse import quote, urlsplit

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import Count, PcapName, mcp
from . import capture
from .capture import Filter, load, matching, pcap_path, proto_of
from .raw import describe

TOP = 10


def ips(pkt: Packet) -> tuple[str, str] | None:
    ip = pkt.getlayer(scapy.IP) or pkt.getlayer(scapy.IPv6)
    return (ip.src, ip.dst) if ip else None


def tally(table: dict[Any, dict[str, Any]], key: Any, pkt: Packet, **first: Any) -> None:
    entry = table.setdefault(key, {**first, "packets": 0, "bytes": 0})
    entry["packets"] += 1
    entry["bytes"] += len(pkt)


def stats(pkts: list[Packet]) -> dict[str, Any]:
    protocols: dict[str, dict[str, Any]] = {}
    talkers: dict[str, dict[str, Any]] = {}
    for pkt in pkts:
        proto = proto_of(pkt) or "other"
        tally(protocols, proto, pkt, proto=proto)
        for ip in set(ips(pkt) or ()):
            tally(talkers, ip, pkt, ip=ip)
    busiest = lambda table: sorted(table.values(), key=lambda e: e["bytes"], reverse=True)
    return {
        "packets": len(pkts),
        "bytes": sum(len(p) for p in pkts),
        "start": float(pkts[0].time) if pkts else None,
        "end": float(pkts[-1].time) if pkts else None,
        "link_type": type(pkts[0]).__name__ if pkts else None,
        "protocols": busiest(protocols),
        "talkers": busiest(talkers)[:TOP],
    }


def flows(pkts: list[Packet]) -> list[dict[str, Any]]:
    """Group IP packets into conversations. Both directions count as one flow, named from its first packet."""
    table: dict[Any, dict[str, Any]] = {}
    for pkt in pkts:
        pair = ips(pkt)
        if pair is None:
            continue
        l4 = pkt.getlayer(scapy.TCP) or pkt.getlayer(scapy.UDP)
        proto, sport, dport = proto_of(pkt), l4.sport if l4 else None, l4.dport if l4 else None
        key = (proto, frozenset([(pair[0], sport), (pair[1], dport)]))
        tally(table, key, pkt, proto=proto, src=pair[0], sport=sport, dst=pair[1], dport=dport)
        table[key].setdefault("start", float(pkt.time))
        table[key]["end"] = float(pkt.time)
    return sorted(table.values(), key=lambda f: f["bytes"], reverse=True)


@mcp.tool
def pcap_list() -> dict[str, Any]:
    """List the pcap files in the captures directory, newest first.

    Returns count and one row per file: name, bytes and modified (epoch seconds). Pass a name as `pcap` to the other pcap tools.
    """
    root = capture.CAPTURES
    files = [p for p in root.iterdir() if p.is_file() and not p.name.startswith(".")] if root.is_dir() else []
    rows = [{"name": p.name, "bytes": p.stat().st_size, "modified": p.stat().st_mtime} for p in files]
    return {"count": len(rows), "pcaps": sorted(rows, key=lambda r: r["modified"], reverse=True)}


@mcp.tool
def pcap_stats(pcap: PcapName) -> dict[str, Any]:
    """Summarise a pcap: size, time range, protocols and busiest hosts. Make this the first call on an unfamiliar capture.

    Returns packets, bytes, start, end, link_type (the outermost layer, e.g. Ether or RadioTap),
    protocols (proto, packets, bytes) and the ten busiest talkers (ip, packets, bytes), each largest first.
    """
    return stats(load(pcap))


@mcp.tool
def pcap_flows(pcap: PcapName, offset: Annotated[int, Field(ge=0)] = 0, limit: Count = 50) -> dict[str, Any]:
    """List the conversations in a pcap, largest first, paged with `offset` and `limit`.

    Returns total and one row per flow: proto, src, sport, dst, dport, packets, bytes, start and end.
    Both directions count as one flow, and src is whichever side sent its first packet.
    """
    found = flows(load(pcap))
    return {"total": len(found), "flows": found[offset : offset + limit]}


@mcp.tool
def pcap_filter(pcap: PcapName, filter: Filter, save_as: PcapName) -> dict[str, Any]:
    """Write the packets of a pcap that match a BPF filter to a new pcap, so other tools can work on the subset.

    Returns matched and saved. When nothing matches no file is written and saved is null.
    """
    path = pcap_path(save_as)
    pkts = [p for _, p in matching(load(pcap), filter)]
    if pkts:
        scapy.wrpcap(str(path), pkts)
    return {"matched": len(pkts), "saved": path.name if pkts else None}


@mcp.tool
def decode(
    pcap: Annotated[str | None, Field(description="Pcap file name, to decode the packet at `index`")] = None,
    index: Annotated[int, Field(ge=0, description="Packet position in the pcap, as given by pcap_read")] = 0,
    hex: Annotated[str | None, Field(description="Raw packet bytes as hex, instead of a pcap")] = None,
    first_layer: Annotated[str, Field(description="Scapy layer the hex starts with, e.g. Ether, IP, RadioTap or EIR_Hdr")] = "Ether",
) -> dict[str, Any]:
    """Show every layer and field of one packet, taken from a pcap or from raw hex.

    Returns summary, time, hex and layers, in the same form the craft tool uses.
    """
    if (pcap is None) == (hex is None):
        raise ValueError("give either pcap (with index) or hex")
    if pcap is not None:
        pkts = load(pcap)
        if index >= len(pkts):
            raise ValueError(f"{pcap} has {len(pkts)} packets; index must be below that")
        return describe(pkts[index])
    cls = getattr(scapy, first_layer, None)
    if not (isinstance(cls, type) and issubclass(cls, Packet)):
        raise ValueError(f"unknown Scapy layer: {first_layer!r}")
    try:
        return describe(cls(bytes.fromhex(hex.removeprefix("hex:"))))
    except ValueError:
        raise ValueError("hex must be an even number of hex digits") from None


def http_upload(url: str, name: str, data: bytes) -> int:
    """POST the raw file with a bearer token: the shape most HTTP upload endpoints accept."""
    req = urllib.request.Request(url.replace("{filename}", quote(name, safe="")), data=data, method="POST")
    req.add_header("Content-Type", "application/octet-stream")
    if token := os.environ.get("REAPR_UPLOAD_TOKEN"):
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        raise ValueError(f"upload rejected with HTTP {e.code}: {e.read(500).decode(errors='replace')}") from None
    except urllib.error.URLError as e:
        raise ValueError(f"upload failed: {e.reason}") from None


# Destination adapters by URL scheme. Add one (e.g. "s3") without changing the tool.
UPLOADERS = {"http": http_upload, "https": http_upload}


@mcp.tool
def pcap_upload(pcap: PcapName) -> dict[str, Any]:
    """Send a saved pcap to the destination configured on the server (an HTTP endpoint) for analysis elsewhere. Trim it with pcap_filter first if only part is needed.

    Returns pcap, destination (host only), bytes and status. Does nothing unless the server sets REAPR_UPLOAD_URL.
    """
    url = os.environ.get("REAPR_UPLOAD_URL")
    if not url:
        raise ValueError("no upload destination is configured; the server owner must set REAPR_UPLOAD_URL")
    parts = urlsplit(url)
    upload = UPLOADERS.get(parts.scheme)
    if upload is None:
        raise ValueError(f"REAPR_UPLOAD_URL scheme {parts.scheme!r} is not supported; use one of {sorted(UPLOADERS)}")
    path = pcap_path(pcap)
    if not path.is_file():
        raise ValueError(f"no such pcap: {pcap}; see pcap_list")
    data = path.read_bytes()
    return {"pcap": pcap, "destination": parts.hostname, "bytes": len(data), "status": upload(url, pcap, data)}
