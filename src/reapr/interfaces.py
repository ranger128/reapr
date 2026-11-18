"""One list and one setter for every interface: wired and other network interfaces, WiFi adapters and Bluetooth adapters."""

import re
from pathlib import Path
from typing import Annotated, Any, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.utils import ltoa

from . import bluetooth, wifi
from .app import Fail, mcp
from .rfkill import blocked, unblock

Name = Annotated[str, Field(description="Interface name from iface_list, e.g. eth0, wlan1 or hci0")]


def kind_of(iface: str) -> str:
    """network, wifi or bluetooth, after checking the interface exists."""
    if re.fullmatch(r"hci\d+", iface) and (bluetooth.SYSFS / iface).exists():
        return "bluetooth"
    if Path(iface).name == iface and (wifi.SYSFS / iface).exists():
        return "wifi" if (wifi.SYSFS / iface / "phy80211").exists() else "network"
    raise Fail(f"no interface named {iface!r}", "pick a name from iface_list")


def read(iface: str, field: str) -> str | None:
    try:
        return (wifi.SYSFS / iface / field).read_text().strip()
    except OSError:
        return None


def rows() -> list[dict[str, Any]]:
    """Every interface as the same flat row; fields that do not apply to its kind are null."""
    blank = {"mode": None, "channel": None, "monitor_capable": None, "le_capable": None, "blocked": None}
    scapy.conf.ifaces.reload()  # pick up adapters plugged in since start-up
    ips = {i.name: i.ips for i in scapy.conf.ifaces.values()}
    names = sorted(p.name for p in wifi.SYSFS.iterdir()) if wifi.SYSFS.is_dir() else sorted(ips)
    radios: dict[str, dict[str, Any]] = {}
    if any((wifi.SYSFS / n / "phy80211").exists() for n in names):
        try:
            radios = wifi.adapters()
        except Fail:
            pass  # iw is missing: still list the adapters, without mode and channel
    out = []
    for name in names:
        flags = read(name, "flags")
        row = {"name": name, "kind": "network", "mac": read(name, "address"), "up": bool(int(flags, 16) & 1) if flags else None,  # IFF_UP
               "ipv4": ips.get(name, {}).get(4, []), "ipv6": ips.get(name, {}).get(6, []), **blank}
        if (wifi.SYSFS / name / "phy80211").exists():
            row.update(kind="wifi", blocked=blocked(wifi.SYSFS / name / "phy80211"), **radios.get(name, {}))
        out.append(row)
    for adapter in bluetooth.adapters():
        info = bluetooth.adapter_info(adapter)
        out.append({"name": adapter, "kind": "bluetooth", "mac": info["address"], "up": info["powered"], "ipv4": [], "ipv6": [],
                    **blank, "le_capable": info["le_capable"], "blocked": info["blocked"]})
    return out


@mcp.tool
def iface_list() -> dict[str, Any]:
    """List every interface this machine has: network interfaces, WiFi adapters and Bluetooth adapters. Call this first.

    Returns default (the interface tools use when `iface` is unset), count, routes and one row per interface, all with
    the same fields: name, kind ("network", "wifi" or "bluetooth"), mac, up, ipv4, ipv6, mode and channel (WiFi),
    monitor_capable (WiFi), le_capable (Bluetooth) and blocked (null, "soft" or "hard" when rfkill has turned a radio off).
    Fields that do not apply to a kind are null. Every interface works with capture and capture_start; change one with iface_set.
    """
    found = rows()
    return {
        "default": str(scapy.conf.iface),
        "count": len(found),
        "interfaces": found,
        "routes": [
            {"network": ltoa(net), "netmask": ltoa(mask), "gateway": gw, "iface": iface, "source": src, "metric": metric}
            for net, mask, gw, iface, src, metric in scapy.conf.route.routes
        ],
    }


@mcp.tool
def iface_set(
    iface: Name,
    up: Annotated[bool | None, Field(description="Bring the interface up (power a radio on) or down")] = None,
    mode: Annotated[Literal["managed", "monitor"] | None, Field(description="WiFi only: managed (normal) or monitor, which wifi_scan and wifi_client_scan need")] = None,
    channel: Annotated[int | None, Field(ge=1, le=233, description="WiFi only, in monitor mode: channel to listen on, e.g. 1, 6, 11 or 36")] = None,
) -> dict[str, Any]:
    """Change one interface of any kind and return its new row, as iface_list shows it.

    up works for every kind: for a radio, true also clears an rfkill soft block first. Taking down the interface
    that carries your own connection to reapr cuts you off, and powering off a Bluetooth adapter drops its connections.
    mode and channel apply to WiFi adapters only. Monitor mode disconnects the adapter from its WiFi network until it
    is set back to managed. Nearly all 2.4 GHz networks are on channels 1, 6 and 11; common 5 GHz ones are 36 to 48 and 149 to 165.
    """
    if up is None and mode is None and channel is None:
        raise Fail("nothing to change", "pass up, mode or channel")
    kind = kind_of(iface)
    if kind != "wifi" and (mode or channel):
        raise Fail(f"{iface} is a {kind} interface, and mode and channel apply only to WiFi adapters", "pick a row with kind wifi from iface_list")
    if kind == "bluetooth":
        bluetooth.set_power(iface, up)
    else:
        if mode:
            wifi.set_mode(iface, mode)
        if channel:
            wifi.run("iw", "dev", iface, "set", "channel", str(channel))
        if up is not None:
            if up and kind == "wifi":
                unblock(wifi.SYSFS / iface / "phy80211", iface)
            wifi.run("ip", "link", "set", iface, "up" if up else "down")
    return next((r for r in rows() if r["name"] == iface), {"name": iface, "kind": kind})
