"""WiFi tools: passive, receive-only scanning on a monitor-mode interface."""

from pathlib import Path
from typing import Annotated, Any

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import mcp

SYSFS = Path("/sys/class/net")
RADIOTAP = "803"  # ARPHRD_IEEE80211_RADIOTAP: what a monitor-mode interface reports


def channel_of(freq: int | None) -> int | None:
    """Channel number for a centre frequency in MHz (2.4, 5 and 6 GHz bands)."""
    if not freq:
        return None
    if freq == 2484:
        return 14
    if freq < 2484:
        return (freq - 2407) // 5
    return (freq - 5950) // 5 if freq >= 5955 else (freq - 5000) // 5


def ap_row(pkt: Packet) -> dict[str, Any] | None:
    """One flat row for a beacon or probe response, or None for any other frame."""
    frame = pkt.getlayer(scapy.Dot11Beacon) or pkt.getlayer(scapy.Dot11ProbeResp)
    if frame is None:
        return None
    stats = frame.network_stats()
    radio = pkt.getlayer(scapy.RadioTap)
    return {
        "ssid": (stats.get("ssid") or "").strip("\x00"),  # empty for a hidden network
        "bssid": pkt[scapy.Dot11].addr3,
        # 5 GHz beacons often omit the channel element, so fall back to the radio's frequency.
        "channel": stats.get("channel") or channel_of(getattr(radio, "ChannelFrequency", None)),
        "signal_dbm": getattr(radio, "dBm_AntSignal", None),
        "encryption": ", ".join(sorted(stats.get("crypto") or [])) or None,
    }


def strongest(rows: dict[str, dict[str, Any]], pkt: Packet) -> None:
    """Keep one row per BSSID, the one heard loudest."""
    row = ap_row(pkt)
    if row is None or row["bssid"] is None:
        return
    old = rows.get(row["bssid"])
    if old is None or (row["signal_dbm"] or -999) > (old["signal_dbm"] or -999):
        # A probe response to someone else may carry the name a hidden beacon leaves out.
        rows[row["bssid"]] = {**row, "ssid": row["ssid"] or (old["ssid"] if old else "")}
    elif not old["ssid"]:
        old["ssid"] = row["ssid"]


@mcp.tool
def wifi_scan(
    interface: Annotated[str, Field(description="Wireless interface that is already in monitor mode, e.g. wlan0mon")],
    seconds: Annotated[float, Field(gt=0, le=120, description="How long to listen")] = 10,
) -> dict[str, Any]:
    """List nearby WiFi access points by listening for their beacons. Receive-only: nothing is transmitted.

    Returns one row per access point, strongest first: ssid (empty when hidden), bssid, channel,
    signal_dbm (closer to 0 is stronger) and encryption (e.g. "WPA2/PSK", "OPN" for open).
    Only the channel the adapter is tuned to is heard; this tool does not change channels.
    """
    link = SYSFS / interface / "type"
    if Path(interface).name != interface or not link.is_file():
        raise ValueError(f"no such interface: {interface}")
    if link.read_text().strip() != RADIOTAP:
        raise ValueError(f"{interface} is not in monitor mode; put it in monitor mode on the host first")
    rows: dict[str, dict[str, Any]] = {}
    scapy.sniff(iface=interface, timeout=seconds, store=False, prn=lambda p: strongest(rows, p))
    found = sorted(rows.values(), key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "access_points": found}
