"""The MCP app and the parameter types every tool module shares."""

from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

MAX_PACKETS = 1000

mcp = FastMCP(
    "reapr",
    instructions=(
        "Network probing tools built on Scapy, named <noun>_<verb>: list shows what this machine has, "
        "scan finds things, probe tests targets you name, query asks a service one question. "
        "To find what else is on the network use ping_scan, dhcp_scan, mdns_scan and ssdp_scan. "
        "Start with iface_list, arp_scan, ping, tcp_probe, udp_probe, dns_query, traceroute, capture and pcap_read. "
        "For a saved capture go pcap_stats, pcap_flows, pcap_filter, pcap_read, then decode for one packet, and pcap_upload to send it off for analysis. "
        "For nearby WiFi networks use wifi_list, wifi_set_mode, wifi_set_channel, wifi_scan and wifi_client_scan. "
        "For nearby Bluetooth devices use bt_list, then ble_scan. "
        "Each takes a few plain parameters and returns flat rows whose values (ip, port, "
        "pcap name) feed straight into the next tool. Tool calls run in parallel, so to see the "
        "traffic a tool causes, call capture alongside it. For a long capture that keeps running while you work, use capture_start, capture_list and capture_stop. Use the advanced tools (craft, send, "
        "send_recv) only when no simple tool can express the packet you need."
    ),
)

Host = Annotated[str, Field(description="Target IPv4 address or hostname")]
Ports = Annotated[list[Annotated[int, Field(ge=1, le=65535)]], Field(min_length=1, max_length=MAX_PACKETS, description="Port numbers, e.g. [22, 80, 443]")]
Iface = Annotated[str | None, Field(description="Interface name from `iface_list`; leave unset to let routing choose")]
Count = Annotated[int, Field(ge=1, le=MAX_PACKETS)]
Timeout = Annotated[float, Field(gt=0, le=300, description="Seconds to wait for replies")]
Seconds = Annotated[float, Field(gt=0, le=300, description="How long to listen")]
Detail = Annotated[bool, Field(description="Also return each packet's hex and per-layer fields")]
PcapName = Annotated[str, Field(description="File name inside the captures directory, e.g. scan.pcap")]


def on(iface: str | None) -> dict[str, str]:
    # Scapy treats an explicit iface=None differently from an omitted one.
    return {"iface": iface} if iface else {}
