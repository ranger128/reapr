"""The MCP app and the parameter types every tool module shares."""

from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.middleware import Middleware
from pydantic import Field

MAX_PACKETS = 1000

class Fail(ToolError):
    """How every tool fails: what went wrong, then what to do about it."""

    def __init__(self, reason: str, fix: str):
        super().__init__(f"{reason}. Fix: {fix}")


def explain(e: Exception) -> Fail:
    """The same reason-and-fix shape for failures no tool anticipated."""
    if isinstance(e, PermissionError) or getattr(e, "errno", None) in (1, 13):  # EPERM, EACCES
        return Fail(f"permission denied: {e}", "run reapr with --cap-add NET_RAW --cap-add NET_ADMIN, or as root on the host")
    errors = getattr(e, "errors", None)
    if callable(errors):  # pydantic: one line per bad argument
        bad = "; ".join(f"{'.'.join(map(str, err['loc'][-1:]))}: {err['msg']}" for err in errors())
        return Fail(f"invalid arguments: {bad}", "check the parameter descriptions in this tool's schema")
    return Fail(f"unexpected {type(e).__name__}: {e}", "check the arguments; if they look right, report this as a reapr bug")


class Explain(Middleware):
    async def on_call_tool(self, context, call_next):
        try:
            return await call_next(context)
        except Fail:
            raise
        except Exception as e:
            # FastMCP wraps the original error; explain that one.
            raise explain(e.__cause__ if isinstance(e.__cause__, Exception) else e) from e


mcp = FastMCP(
    "reapr",
    instructions=(
        "Network, WiFi and Bluetooth tools built on Scapy, named <noun>_<verb>: list shows what this machine has, "
        "set changes it, scan finds things, probe tests targets you name, query asks a service one question. "
        "Start with iface_list: it lists network interfaces, WiFi adapters and Bluetooth adapters alike, each with a kind, "
        "and iface_set powers any of them up or down and sets a WiFi adapter's mode and channel. "
        "capture and capture_start record from any interface, Bluetooth adapters included, and pcap_upload sends a saved capture off for analysis. "
        "To find what else is on the network use arp_scan, ping_scan, dhcp_scan, mdns_scan and ssdp_scan, then ping, tcp_probe, udp_probe, dns_query and traceroute. "
        "For a saved capture go pcap_stats, pcap_flows, pcap_filter, pcap_read, then decode for one packet. "
        "For nearby WiFi use wifi_scan and wifi_client_scan on a monitor-mode adapter; for nearby Bluetooth devices use ble_scan. "
        "Each takes a few plain parameters and returns flat rows whose values (ip, port, pcap name) feed straight into the next tool. "
        "Tool calls run in parallel, so to see the traffic a tool causes, call capture alongside it. "
        "Every error says what went wrong, then 'Fix:' and what to do next. "
        "Use the advanced tools (craft, send, send_recv) only when no simple tool can express the packet you need."
    ),
)
mcp.add_middleware(Explain())

Host = Annotated[str, Field(description="Target IPv4 address or hostname")]
Ports = Annotated[list[Annotated[int, Field(ge=1, le=65535)]], Field(min_length=1, max_length=MAX_PACKETS, description="Port numbers, e.g. [22, 80, 443]")]
Iface = Annotated[str | None, Field(description="Interface name from iface_list; leave unset to let routing choose")]
Count = Annotated[int, Field(ge=1, le=MAX_PACKETS)]
Timeout = Annotated[float, Field(gt=0, le=300, description="Seconds to wait for replies")]
Seconds = Annotated[float, Field(gt=0, le=300, description="How long to listen")]
Detail = Annotated[bool, Field(description="Also return each packet's hex and per-layer fields")]
PcapName = Annotated[str, Field(description="File name inside the captures directory, e.g. scan.pcap")]


def on(iface: str | None) -> dict[str, str]:
    # Scapy treats an explicit iface=None differently from an omitted one.
    return {"iface": iface} if iface else {}
