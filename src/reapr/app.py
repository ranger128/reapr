"""The MCP app and the parameter types every tool module shares."""

from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

MAX_PACKETS = 1000

mcp = FastMCP(
    "reapr",
    instructions=(
        "Network probing tools built on Scapy. Start with the simple tools: interfaces, "
        "arp_scan, ping, tcp_probe, udp_probe, dns_query, traceroute, sniff and read_pcap. "
        "For nearby WiFi networks use wifi_interfaces, set_wifi_mode, set_wifi_channel and wifi_scan. "
        "Each takes a few plain parameters and returns flat rows whose values (ip, port, "
        "pcap name) feed straight into the next tool. Use the advanced tools (craft, send, "
        "send_recv, write_pcap) only when no simple tool can express the packet you need."
    ),
)

Host = Annotated[str, Field(description="Target IPv4 address or hostname")]
Ports = Annotated[list[Annotated[int, Field(ge=1, le=65535)]], Field(min_length=1, max_length=MAX_PACKETS, description="Port numbers, e.g. [22, 80, 443]")]
Iface = Annotated[str | None, Field(description="Interface name from `interfaces`; leave unset to let routing choose")]
Count = Annotated[int, Field(ge=1, le=MAX_PACKETS)]
Timeout = Annotated[float, Field(gt=0, le=300, description="Seconds to wait for replies")]
PcapName = Annotated[str, Field(description="File name inside the captures directory, e.g. scan.pcap")]


def on(iface: str | None) -> dict[str, str]:
    # Scapy treats an explicit iface=None differently from an omitted one.
    return {"iface": iface} if iface else {}
