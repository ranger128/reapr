"""WiFi tools: list wireless interfaces, set their mode and channel, and scan passively."""

import re
import subprocess
from pathlib import Path
from typing import Annotated, Any, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import mcp

SYSFS = Path("/sys/class/net")
RADIOTAP = "803"  # ARPHRD_IEEE80211_RADIOTAP: what a monitor-mode interface reports


Wlan = Annotated[str, Field(description="Wireless interface name from wifi_interfaces, e.g. wlan0")]


def run(*args: str) -> str:
    """Run iw or ip and return its output, turning a failure into a readable error."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=10)
    except FileNotFoundError:
        raise ValueError(f"{args[0]} is not installed") from None
    if done.returncode:
        raise ValueError(f"{' '.join(args)} failed: {done.stderr.strip() or done.returncode}")
    return done.stdout


def wireless(interface: str) -> str:
    """Check that the name is a real wireless interface before it reaches a command line."""
    if Path(interface).name != interface or not (SYSFS / interface).exists():
        raise ValueError(f"no such interface: {interface}")
    if not (SYSFS / interface / "phy80211").exists():
        raise ValueError(f"{interface} is not a wireless interface")
    return interface


def parse_iw_dev(text: str) -> list[dict[str, Any]]:
    """Rows from `iw dev`: name, phy, mac, mode and channel (None when the radio is not tuned)."""
    rows: list[dict[str, Any]] = []
    phy = None
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key.startswith("phy#"):
            phy = "phy" + key[4:]
        elif key == "Interface":
            rows.append({"name": value, "phy": phy, "mac": None, "mode": None, "channel": None})
        elif key == "Unnamed/non-netdev":  # e.g. a P2P device: its fields must not land on the previous row
            rows.append({"name": None})
        elif rows and key == "addr":
            rows[-1]["mac"] = value
        elif rows and key == "type":
            rows[-1]["mode"] = value
        elif rows and key == "channel":
            rows[-1]["channel"] = int(value.split()[0])
    return [r for r in rows if r["name"]]


def supports_monitor(phy_info: str) -> bool:
    modes = re.search(r"Supported interface modes:\n((?:\s*\* .*\n?)+)", phy_info)
    return bool(modes and re.search(r"\* monitor\b", modes.group(1)))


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
def wifi_interfaces() -> dict[str, Any]:
    """List wireless interfaces with their current mode, channel and whether they can do monitor mode.

    Returns a row per interface: name, phy, mac, mode (e.g. managed or monitor), channel and
    monitor_capable. Pass a name to set_wifi_mode, set_wifi_channel and wifi_scan.
    """
    rows = parse_iw_dev(run("iw", "dev"))
    capable = {phy: supports_monitor(run("iw", "phy", phy, "info")) for phy in {r["phy"] for r in rows}}
    return {"interfaces": [{**r, "monitor_capable": capable[r["phy"]]} for r in rows]}


@mcp.tool
def set_wifi_mode(interface: Wlan, mode: Literal["managed", "monitor"]) -> dict[str, Any]:
    """Switch a wireless interface between managed (normal) and monitor mode.

    Monitor mode is what wifi_scan needs. It disconnects the interface from its WiFi network
    until it is set back to managed, so do not use the adapter that carries your own connection.
    """
    wireless(interface)
    run("ip", "link", "set", interface, "down")
    try:
        run("iw", "dev", interface, "set", "type", mode)
    finally:
        run("ip", "link", "set", interface, "up")  # never leave the interface down after a refused change
    return {"interface": interface, "mode": mode}


@mcp.tool
def set_wifi_channel(interface: Wlan, channel: Annotated[int, Field(ge=1, le=233, description="Channel number, e.g. 1, 6, 11 or 36")]) -> dict[str, Any]:
    """Tune a monitor-mode interface to a channel, so the next wifi_scan hears that channel.

    Nearly all 2.4 GHz networks are on channels 1, 6 and 11. Common 5 GHz channels are 36, 40, 44, 48 and 149 to 165.
    """
    run("iw", "dev", wireless(interface), "set", "channel", str(channel))
    return {"interface": interface, "channel": channel}


@mcp.tool
def wifi_scan(
    interface: Annotated[str, Field(description="Wireless interface that is already in monitor mode (see wifi_interfaces and set_wifi_mode)")],
    seconds: Annotated[float, Field(gt=0, le=120, description="How long to listen")] = 10,
) -> dict[str, Any]:
    """List nearby WiFi access points by listening for their beacons. Receive-only: nothing is transmitted.

    Returns one row per access point, strongest first: ssid (empty when hidden), bssid, channel,
    signal_dbm (closer to 0 is stronger) and encryption (e.g. "WPA2/PSK", "OPN" for open).
    Only the channel the adapter is tuned to is heard: call set_wifi_channel between scans to cover more.
    """
    link = SYSFS / interface / "type"
    if Path(interface).name != interface or not link.is_file():
        raise ValueError(f"no such interface: {interface}")
    if link.read_text().strip() != RADIOTAP:
        raise ValueError(f"{interface} is not in monitor mode; switch it with set_wifi_mode first")
    rows: dict[str, dict[str, Any]] = {}
    scapy.sniff(iface=interface, timeout=seconds, store=False, prn=lambda p: strongest(rows, p))
    found = sorted(rows.values(), key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "access_points": found}
