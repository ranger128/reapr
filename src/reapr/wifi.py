"""WiFi tools: list wireless interfaces, set their mode and channel, and passively scan for networks and clients."""

import re
import subprocess
from pathlib import Path
from typing import Annotated, Any, Callable, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import PcapName, mcp
from .capture import load, pcap_path
from .probes import vendor
from .rfkill import blocked, unblock

SYSFS = Path("/sys/class/net")
RADIOTAP = "803"  # ARPHRD_IEEE80211_RADIOTAP: what a monitor-mode interface reports


Wlan = Annotated[str, Field(description="Wireless interface name from wifi_list, e.g. wlan0")]
Monitor = Annotated[str | None, Field(description="Wireless interface that is already in monitor mode (see wifi_list and wifi_set_mode)")]
Source = Annotated[PcapName | None, Field(description="Read a saved capture instead of listening live")]
Listen = Annotated[float, Field(gt=0, le=300, description="How long to listen, shared evenly between `channels`")]
Channels = Annotated[list[Annotated[int, Field(ge=1, le=233)]] | None, Field(max_length=60, description="Channels to hop through, e.g. [1, 6, 11]. Leave unset to stay on the current channel")]
SaveAs = Annotated[PcapName | None, Field(description="Also save every frame heard under this pcap file name")]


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


def client_frame(pkt: Packet) -> tuple[str, str | None, str | None, bool] | None:
    """What a frame says about a client: its mac, the network it is on, a network name it asked for, and whether it sent the frame."""
    dot11 = pkt.getlayer(scapy.Dot11)
    if dot11 is None:
        return None
    if pkt.haslayer(scapy.Dot11ProbeReq):
        ssid = pkt[scapy.Dot11Elt].info.decode(errors="replace") if pkt.haslayer(scapy.Dot11Elt) and pkt[scapy.Dot11Elt].ID == 0 else ""
        return dot11.addr2, None, ssid or None, True
    if dot11.type != 2:
        return None
    to_ap, from_ap = bool(int(dot11.FCfield) & 1), bool(int(dot11.FCfield) & 2)
    if to_ap == from_ap:  # ad hoc or bridge traffic: neither side is a client of an access point
        return None
    mac, bssid = (dot11.addr2, dot11.addr1) if to_ap else (dot11.addr1, dot11.addr2)
    if mac is None or int(mac[:2], 16) & 1:  # broadcast and multicast receivers are not devices
        return None
    return mac, bssid, None, to_ap


def note_client(rows: dict[str, dict[str, Any]], pkt: Packet) -> None:
    """Fold one frame into the row of the client it belongs to."""
    seen = client_frame(pkt)
    if seen is None or seen[0] is None:
        return
    mac, bssid, ssid, sent = seen
    row = rows.setdefault(mac, {"mac": mac, "vendor": vendor(mac), "bssid": None, "probed_ssids": [], "signal_dbm": None, "frames": 0})
    row["frames"] += 1
    row["bssid"] = bssid or row["bssid"]
    if ssid and ssid not in row["probed_ssids"]:
        row["probed_ssids"].append(ssid)
    signal = getattr(pkt.getlayer(scapy.RadioTap), "dBm_AntSignal", None) if sent else None  # only its own frames show how loud it is
    if signal is not None and signal > (row["signal_dbm"] or -999):
        row["signal_dbm"] = signal


def hear(iface: str | None, pcap: str | None, seconds: float, channels: list[int] | None, save_as: str | None, handle: Callable[[Packet], None]) -> str | None:
    """Feed every frame from a monitor-mode interface or a saved pcap to `handle`. Returns the pcap name written, if any."""
    if (iface is None) == (pcap is None):
        raise ValueError("give either iface (to listen live) or pcap (to read a saved capture)")
    path = pcap_path(save_as) if save_as else None
    if pcap is not None:
        frames = load(pcap)
        for frame in frames:
            handle(frame)
        if path:
            scapy.wrpcap(str(path), frames)
        return path.name if path else None
    link = SYSFS / iface / "type"
    if Path(iface).name != iface or not link.is_file():
        raise ValueError(f"no such interface: {iface}")
    if link.read_text().strip() != RADIOTAP:
        raise ValueError(f"{iface} is not in monitor mode; switch it with wifi_set_mode first")
    writer = scapy.PcapWriter(str(path)) if path else None

    def each(frame: Packet) -> None:
        handle(frame)
        if writer:
            writer.write(frame)

    try:
        for channel in channels or [None]:
            if channel is not None:
                run("iw", "dev", iface, "set", "channel", str(channel))
            scapy.sniff(iface=iface, timeout=seconds / len(channels or [None]), store=False, prn=each)
    finally:
        if writer:
            writer.close()
    return path.name if path else None


@mcp.tool
def wifi_list() -> dict[str, Any]:
    """List wireless interfaces with their current mode, channel and whether they can do monitor mode.

    Returns count and a row per interface: name, phy, mac, mode (e.g. managed or monitor), channel, monitor_capable and
    blocked (null, "soft" or "hard" when rfkill has turned the radio off). Pass a name to wifi_set_mode,
    wifi_set_channel and wifi_scan. wifi_set_mode clears a soft block; a hard block is a physical switch or BIOS setting.
    """
    rows = parse_iw_dev(run("iw", "dev"))
    capable = {phy: supports_monitor(run("iw", "phy", phy, "info")) for phy in {r["phy"] for r in rows}}
    return {"count": len(rows), "interfaces": [{**r, "monitor_capable": capable[r["phy"]], "blocked": blocked(SYSFS / r["name"] / "phy80211")} for r in rows]}


@mcp.tool
def wifi_set_mode(iface: Wlan, mode: Literal["managed", "monitor"]) -> dict[str, Any]:
    """Switch a wireless interface between managed (normal) and monitor mode.

    Monitor mode is what wifi_scan needs. It disconnects the interface from its WiFi network
    until it is set back to managed, so do not use the adapter that carries your own connection.
    Clears an rfkill soft block on the radio first.
    """
    unblock(SYSFS / wireless(iface) / "phy80211", iface)
    run("ip", "link", "set", iface, "down")
    try:
        run("iw", "dev", iface, "set", "type", mode)
    finally:
        run("ip", "link", "set", iface, "up")  # never leave the interface down after a refused change
    return {"iface": iface, "mode": mode}


@mcp.tool
def wifi_set_channel(iface: Wlan, channel: Annotated[int, Field(ge=1, le=233, description="Channel number, e.g. 1, 6, 11 or 36")]) -> dict[str, Any]:
    """Tune a monitor-mode interface to a channel, so the next wifi_scan hears that channel.

    Nearly all 2.4 GHz networks are on channels 1, 6 and 11. Common 5 GHz channels are 36, 40, 44, 48 and 149 to 165.
    """
    run("iw", "dev", wireless(iface), "set", "channel", str(channel))
    return {"iface": iface, "channel": channel}


@mcp.tool
def wifi_scan(iface: Monitor = None, pcap: Source = None, seconds: Listen = 10, channels: Channels = None, save_as: SaveAs = None) -> dict[str, Any]:
    """List nearby WiFi access points by listening for their beacons. Receive-only: nothing is transmitted.

    Returns count, saved and one row per access point, strongest first: ssid (empty when hidden), bssid, channel,
    signal_dbm (closer to 0 is stronger) and encryption (e.g. "WPA2/PSK", "OPN" for open).
    A radio hears one channel at a time, so pass `channels` to cover more than the current one:
    [1, 6, 11] finds nearly all 2.4 GHz networks, and 36, 40, 44, 48 and 149 to 165 are the common 5 GHz ones.
    """
    rows: dict[str, dict[str, Any]] = {}
    saved = hear(iface, pcap, seconds, channels, save_as, lambda p: strongest(rows, p))
    found = sorted(rows.values(), key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "saved": saved, "access_points": found}


@mcp.tool
def wifi_client_scan(
    iface: Monitor = None,
    pcap: Source = None,
    seconds: Listen = 30,
    channels: Channels = None,
    bssid: Annotated[str | None, Field(description="Only clients on this network, as a bssid from wifi_scan")] = None,
    save_as: SaveAs = None,
) -> dict[str, Any]:
    """List nearby WiFi client devices (phones, laptops, sensors) by listening to what they send. Receive-only: nothing is transmitted.

    Returns count, saved and one row per client, strongest first: mac, vendor, bssid (the network it is on, or null
    when it was only heard searching), probed_ssids (network names it asked for), signal_dbm and frames.
    Clients are quiet when idle, so listen longer than for wifi_scan, and stay on the network's own channel when `bssid` is set.
    Many phones use a random mac when not connected, so one device can appear as several rows with no vendor.
    """
    rows: dict[str, dict[str, Any]] = {}
    saved = hear(iface, pcap, seconds, channels, save_as, lambda p: note_client(rows, p))
    found = [r for r in rows.values() if bssid is None or (r["bssid"] or "").lower() == bssid.lower()]
    found.sort(key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "saved": saved, "clients": found}
